package flow

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"veth-manager/internal/firewall"
)

const (
	dropHTTPBatchLimit = 500
	dropHTTPBodyLimit  = 2 << 20
	dropHTTPPrefix     = `{"schema_version":1,"events":[`
	dropHTTPSuffix     = `]}`
)

type dropEndpoint struct {
	IP   *string `json:"ip"`
	Port *uint16 `json:"port"`
}

type dropEvent struct {
	EventID          string       `json:"event_id"`
	Timestamp        string       `json:"timestamp"`
	Hostname         string       `json:"hostname"`
	Interface        string       `json:"interface"`
	Action           string       `json:"action"`
	Direction        string       `json:"direction"`
	IPVersion        *uint8       `json:"ip_version"`
	Source           dropEndpoint `json:"source"`
	Destination      dropEndpoint `json:"destination"`
	Protocol         *uint8       `json:"protocol"`
	TCPFlags         *[]string    `json:"tcp_flags,omitempty"`
	PacketBytes      uint32       `json:"packet_bytes"`
	RuleID           string       `json:"rule_id"`
	PolicyGeneration uint32       `json:"policy_generation"`
	Reason           string       `json:"reason"`
}

func encodeDropEvent(host string, iface Interface, drop Drop, timestamp time.Time, details dropDetails) ([]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	event := dropEvent{
		EventID:   fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		Timestamp: timestamp.UTC().Format(time.RFC3339Nano), Hostname: host, Interface: iface.Name,
		Action: details.action, Direction: details.direction, PacketBytes: drop.Octets,
		RuleID: details.rule, PolicyGeneration: drop.Generation, Reason: details.reason,
	}
	if drop.Family == 4 || drop.Family == 6 {
		event.IPVersion, event.Protocol = &drop.Family, &drop.Protocol
		source, destination := address(drop.Source, drop.Family), address(drop.Destination, drop.Family)
		event.Source.IP, event.Destination.IP = &source, &destination
		// Malformed packets and unauthorized fragments may not have transport fields.
		if drop.Reason != 2 && drop.Reason != 3 {
			if drop.Protocol == 6 || drop.Protocol == 17 || drop.Protocol == 132 {
				event.Source.Port, event.Destination.Port = &drop.SourcePort, &drop.DestinationPort
			}
			if drop.Protocol == 6 {
				event.TCPFlags = &details.flags
			}
		}
	}
	return json.Marshal(event)
}

type dropHTTPExporter struct {
	url, token string
	client     *http.Client
	cancel     context.CancelFunc
	wake       chan struct{}
	done       chan struct{}

	mu                               sync.Mutex
	pending                          [][]byte
	windows                          []uint64
	buffered                         [][]byte
	known                            map[dropPattern]struct{}
	knownOrder                       []dropPattern
	knownNext                        int
	maxBytes, maxEvents, maxPatterns int
	queuedBytes                      int
	window                           uint64
	nextFlush                        time.Time
	stopping                         bool
	lastErr                          error
	lost                             uint64
	lossErr                          error
}

type dropPattern struct {
	iface, action, direction, rule, reason string
	source, destination                    [16]byte
	destinationPort                        uint16
	family, protocol, flags                uint8
	generation                             uint32
}

func patternForDrop(iface Interface, drop Drop, details dropDetails) dropPattern {
	p := dropPattern{
		iface: iface.Name, action: details.action, direction: details.direction,
		rule: details.rule, reason: details.reason, generation: drop.Generation,
	}
	if drop.Family == 4 || drop.Family == 6 {
		p.family, p.protocol = drop.Family, drop.Protocol
		p.source, p.destination = drop.Source, drop.Destination
		if drop.Reason != 2 && drop.Reason != 3 {
			if drop.Protocol == 6 || drop.Protocol == 17 || drop.Protocol == 132 {
				p.destinationPort = drop.DestinationPort
			}
			if drop.Protocol == 6 {
				p.flags = drop.TCPFlags
			}
		}
	}
	return p
}

type dropHTTPDNSCache struct {
	mu      sync.Mutex
	lookup  func(context.Context, string) ([]net.IPAddr, error)
	now     func() time.Time
	host    string
	expires time.Time
	ips     []net.IPAddr
	err     error
}

func (c *dropHTTPDNSCache) resolve(ctx context.Context, host string) ([]net.IPAddr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if host == c.host && c.now().Before(c.expires) {
		return c.ips, c.err
	}
	ips, err := c.lookup(ctx, host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err == nil && len(ips) == 0 {
		err = fmt.Errorf("resolve HTTP firewall drop host %s: no addresses", host)
	}
	c.host, c.ips, c.err = host, ips, err
	c.expires = c.now().Add(time.Hour)
	return ips, err
}

func (c *dropHTTPDNSCache) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{}
	if _, err := netip.ParseAddr(host); err == nil {
		return dialer.DialContext(ctx, network, address)
	}
	ips, err := c.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var errs []error
	for i, ip := range ips {
		// Share the connection budget so an unreachable address cannot starve fallback.
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		conn, err := dialer.DialContext(attempt, network, net.JoinHostPort(ip.String(), port))
		stop()
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func newDropHTTPExporter(c firewall.Config) (*dropHTTPExporter, error) {
	if c.DropHTTPURL == "" {
		return nil, nil
	}
	if c.DropHTTPMaxBytes == 0 {
		c.DropHTTPMaxBytes = firewall.DefaultDropHTTPMaxBytes
	}
	if c.DropHTTPMaxEvents == 0 {
		c.DropHTTPMaxEvents = firewall.DefaultDropHTTPMaxEvents
	}
	if c.DropHTTPMaxPatterns == 0 {
		c.DropHTTPMaxPatterns = firewall.DefaultDropHTTPMaxPatterns
	}
	if c.DropHTTPMaxBytes < 0 || c.DropHTTPMaxEvents < 0 || c.DropHTTPMaxPatterns < 0 {
		return nil, fmt.Errorf("drop_http_max_bytes, drop_http_max_events and drop_http_max_patterns must be positive integers")
	}
	token := c.DropHTTPToken
	if token != "" {
		if strings.IndexFunc(token, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || strings.ContainsRune("-._~+/=", r))
		}) >= 0 {
			return nil, fmt.Errorf("drop_http_token must contain only bearer-token characters")
		}
	}
	dns := &dropHTTPDNSCache{lookup: net.DefaultResolver.LookupIPAddr, now: time.Now}
	e := &dropHTTPExporter{
		url: c.DropHTTPURL, token: token, wake: make(chan struct{}, 1), done: make(chan struct{}),
		known: make(map[dropPattern]struct{}), nextFlush: time.Now().Add(time.Hour),
		maxBytes: c.DropHTTPMaxBytes, maxEvents: c.DropHTTPMaxEvents, maxPatterns: c.DropHTTPMaxPatterns,
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 5 * time.Second,
				IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 1,
				DialContext: dns.dialContext,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go e.run(ctx)
	return e, nil
}

func (e *dropHTTPExporter) notify() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *dropHTTPExporter) recordLoss(count int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lost += uint64(count)
	e.lossErr = err
}

func (e *dropHTTPExporter) enqueue(events [][]byte) {
	e.mu.Lock()
	e.enqueueLocked(events, 0)
	e.mu.Unlock()
	e.notify()
}

func (e *dropHTTPExporter) enqueueLocked(events [][]byte, window uint64) {
	for _, event := range events {
		if e.admitLocked(event) {
			e.pending = append(e.pending, event)
			e.windows = append(e.windows, window)
		}
	}
}

func (e *dropHTTPExporter) admitLocked(event []byte) bool {
	var err error
	switch {
	case e.stopping:
		err = fmt.Errorf("HTTP firewall drop exporter is shutting down")
	case len(event)+len(dropHTTPPrefix)+len(dropHTTPSuffix) > dropHTTPBodyLimit:
		err = fmt.Errorf("HTTP firewall drop event exceeds 2 MiB request limit")
	case len(e.pending)+len(e.buffered) >= e.maxEvents || len(event) > e.maxBytes-e.queuedBytes:
		err = fmt.Errorf("HTTP firewall drop memory budget exceeded: drop_http_max_bytes=%d drop_http_max_events=%d; overflow_policy=drop-newest", e.maxBytes, e.maxEvents)
	}
	if err != nil {
		e.lost++
		e.lossErr = err
		return false
	}
	e.queuedBytes += len(event)
	return true
}

func (e *dropHTTPExporter) flushBufferedLocked() {
	if len(e.buffered) == 0 {
		return
	}
	e.window++
	for _, event := range e.buffered {
		e.pending = append(e.pending, event)
		e.windows = append(e.windows, e.window)
	}
	e.buffered = nil
}

func (e *dropHTTPExporter) flushDueLocked(now time.Time) {
	if now.Before(e.nextFlush) {
		return
	}
	e.flushBufferedLocked()
	e.nextFlush = e.nextFlush.Add((now.Sub(e.nextFlush)/time.Hour + 1) * time.Hour)
}

type encodedDrop struct {
	event   []byte
	pattern dropPattern
}

func (e *dropHTTPExporter) encode(host string, iface Interface, drop Drop, timestamp time.Time, details dropDetails) (encodedDrop, error) {
	event, err := encodeDropEvent(host, iface, drop, timestamp, details)
	if err != nil {
		e.recordLoss(1, fmt.Errorf("encode HTTP firewall drop: %w", err))
		return encodedDrop{}, err
	}
	return encodedDrop{event: event, pattern: patternForDrop(iface, drop, details)}, nil
}

func (e *dropHTTPExporter) record(host string, iface Interface, drop Drop, timestamp time.Time, details dropDetails) {
	event, err := e.encode(host, iface, drop, timestamp, details)
	if err != nil {
		return
	}
	e.recordEvents([]encodedDrop{event})
}

func (e *dropHTTPExporter) recordEvents(events []encodedDrop) {
	e.mu.Lock()
	e.flushDueLocked(time.Now())
	for _, drop := range events {
		if !e.admitLocked(drop.event) {
			continue
		}
		_, known := e.known[drop.pattern]
		if !known {
			e.pending = append(e.pending, drop.event)
			e.windows = append(e.windows, 0)
			if len(e.knownOrder) < e.maxPatterns {
				e.knownOrder = append(e.knownOrder, drop.pattern)
			} else {
				delete(e.known, e.knownOrder[e.knownNext])
				e.knownOrder[e.knownNext] = drop.pattern
				e.knownNext = (e.knownNext + 1) % e.maxPatterns
			}
			e.known[drop.pattern] = struct{}{}
		} else {
			e.buffered = append(e.buffered, drop.event)
		}
	}
	if e.queuedBytes >= e.maxBytes-e.maxBytes/5 ||
		len(e.pending)+len(e.buffered) >= e.maxEvents-e.maxEvents/5 {
		e.flushBufferedLocked()
	}
	e.mu.Unlock()
	e.notify()
}

func (e *dropHTTPExporter) batch(limit int) ([][]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	size, count := len(dropHTTPPrefix)+len(dropHTTPSuffix), 0
	for i, event := range e.pending {
		extra := len(event)
		if count > 0 {
			extra++
		}
		if count >= limit || size+extra > dropHTTPBodyLimit || (i > 0 && e.windows[i] != e.windows[0]) {
			break
		}
		count++
		size += extra
	}
	return append([][]byte(nil), e.pending[:count]...), e.stopping
}

func (e *dropHTTPExporter) complete(batch [][]byte, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range batch {
		e.queuedBytes -= len(e.pending[i])
		e.pending[i] = nil
	}
	e.pending = e.pending[len(batch):]
	e.windows = e.windows[len(batch):]
	if len(e.pending) == 0 {
		e.pending = nil
		e.windows = nil
	}
	e.lastErr = nil
	if err != nil {
		e.lost += uint64(len(batch))
		e.lossErr = err
	}
}

func (e *dropHTTPExporter) status() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var loss error
	if e.lost > 0 {
		loss = fmt.Errorf("HTTP firewall drop delivery loss: discarded_events=%d; last_error=%w", e.lost, e.lossErr)
	}
	return errors.Join(e.lastErr, loss)
}

func dropRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		const maxSeconds = uint64((1<<63 - 1) / time.Second)
		return time.Duration(min(seconds, maxSeconds)) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, date.Sub(now))
	}
	return 0
}

func (e *dropHTTPExporter) send(ctx context.Context, batch [][]byte) (int, time.Duration, error) {
	body := append([]byte(dropHTTPPrefix), bytes.Join(batch, []byte(","))...)
	body = append(body, dropHTTPSuffix...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return 0, 0, fmt.Errorf("create HTTP firewall drop request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	response, err := e.client.Do(req)
	if err != nil {
		return 0, 0, fmt.Errorf("POST firewall drops: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return response.StatusCode, 0, nil
	}
	// Bound response reads; error bodies may contain sensitive receiver details.
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	err = fmt.Errorf("POST firewall drops returned HTTP %d", response.StatusCode)
	return response.StatusCode, dropRetryAfter(response.Header.Get("Retry-After"), time.Now()), errors.Join(err, readErr)
}

func (e *dropHTTPExporter) run(ctx context.Context) {
	defer close(e.done)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	flush := func() {
		e.mu.Lock()
		e.flushDueLocked(time.Now())
		e.mu.Unlock()
	}
	limit, backoff := dropHTTPBatchLimit, time.Second
	var batch [][]byte
	for {
		flush()
		var stopping bool
		if len(batch) == 0 {
			batch, stopping = e.batch(limit)
		}
		if len(batch) == 0 {
			if stopping {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-e.wake:
				continue
			case <-ticker.C:
				continue
			}
		}
		status, retryAfter, err := e.send(ctx, batch)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			e.complete(batch, nil)
			batch = nil
			backoff = time.Second
			continue
		}
		if status == http.StatusRequestEntityTooLarge && len(batch) > 1 {
			limit = max(1, len(batch)/2)
			batch = batch[:limit]
			continue
		}
		if status != 0 && status != http.StatusTooManyRequests && (status < 500 || status > 599) {
			e.complete(batch, err)
			batch = nil
			backoff = time.Second
			continue
		}
		e.mu.Lock()
		e.lastErr = err
		e.mu.Unlock()
		timer := time.NewTimer(max(backoff, retryAfter))
	waitRetry:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-ticker.C:
				flush()
			case <-timer.C:
				break waitRetry
			}
		}
		backoff = min(30*time.Second, backoff*2)
	}
}

func (e *dropHTTPExporter) close(deadline time.Time) error {
	e.mu.Lock()
	e.flushBufferedLocked()
	e.stopping = true
	e.mu.Unlock()
	e.notify()
	timer := time.NewTimer(max(0, time.Until(deadline)))
	defer timer.Stop()
	select {
	case <-e.done:
	case <-timer.C:
		e.cancel()
		<-e.done
	}
	e.cancel()
	e.client.CloseIdleConnections()
	e.mu.Lock()
	pending := len(e.pending) + len(e.buffered)
	e.mu.Unlock()
	var incomplete error
	if pending > 0 {
		incomplete = fmt.Errorf("HTTP firewall drop shutdown flush incomplete: pending_events=%d", pending)
	}
	return errors.Join(e.status(), incomplete)
}
