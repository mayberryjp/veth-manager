package flow

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"veth-manager/internal/firewall"
)

func testDropHTTP(t *testing.T, handler http.HandlerFunc) *dropHTTPExporter {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	e, err := newDropHTTPExporter(firewall.Config{DropHTTPURL: server.URL + "/v1/firewall/drops", DropHTTPToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	e.client.Transport = server.Client().Transport
	t.Cleanup(func() {
		e.cancel()
		<-e.done
		e.client.CloseIdleConnections()
	})
	return e
}

func waitDropHTTP(t *testing.T, e *dropHTTPExporter, predicate func(int, uint64) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.Lock()
		pending, lost := len(e.pending), e.lost
		e.mu.Unlock()
		if predicate(pending, lost) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTP exporter did not reach expected state: pending=%d lost=%d", pending, lost)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func testDropHTTPQueue() *dropHTTPExporter {
	return &dropHTTPExporter{
		wake: make(chan struct{}, 1), known: make(map[dropPattern]struct{}),
		nextFlush: time.Now().Add(time.Hour),
		maxBytes:  firewall.DefaultDropHTTPMaxBytes, maxEvents: firewall.DefaultDropHTTPMaxEvents,
		maxPatterns: firewall.DefaultDropHTTPMaxPatterns,
	}
}

func TestDropHTTPDNSCacheAcrossConnections(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run("tls="+strconv.FormatBool(secure), func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _, err := net.SplitHostPort(r.Host)
				if err != nil || host != "example.com" {
					t.Errorf("hostname was replaced: %s", r.Host)
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server.EnableHTTP2 = false
			server.Config.SetKeepAlivesEnabled(false)
			if secure {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			scheme := "http"
			if secure {
				scheme = "https"
			}
			e, err := newDropHTTPExporter(firewall.Config{DropHTTPURL: scheme + "://example.com:" + port + "/drops"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := e.close(time.Now().Add(time.Second)); err != nil {
					t.Error(err)
				}
			})
			var lookups atomic.Int32
			cache := &dropHTTPDNSCache{
				now: time.Now,
				lookup: func(ctx context.Context, host string) ([]net.IPAddr, error) {
					lookups.Add(1)
					if host != "example.com" {
						t.Errorf("unexpected DNS host: %s", host)
					}
					return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
				},
			}
			transport := e.client.Transport.(*http.Transport)
			transport.Proxy = nil
			transport.DialContext = cache.dialContext
			if secure {
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				transport.TLSClientConfig = &tls.Config{RootCAs: roots}
			}
			attempts := 1000
			if secure {
				attempts = 3
			}
			for i := 0; i < attempts; i++ {
				if err := e.send(context.Background(), [][]byte{[]byte(`{}`)}); err != nil {
					t.Fatal(err)
				}
			}
			if got := lookups.Load(); got != 1 {
				t.Fatalf("%d new connections caused %d DNS lookups; want 1", attempts, got)
			}
		})
	}
}

func TestDropHTTPDNSCacheRefreshAndFailure(t *testing.T) {
	now := time.Now()
	lookups := 0
	dnsErr := &net.DNSError{Name: "drops.example", Err: "no such host", IsNotFound: true}
	cache := &dropHTTPDNSCache{
		now: func() time.Time { return now },
		lookup: func(context.Context, string) ([]net.IPAddr, error) {
			lookups++
			switch lookups {
			case 1:
				return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
			case 2:
				return nil, dnsErr
			default:
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}}, nil
			}
		},
	}
	for _, elapsed := range []time.Duration{0, time.Minute, 59*time.Minute - time.Nanosecond} {
		now = now.Add(elapsed)
		ips, err := cache.resolve(context.Background(), "drops.example")
		if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
			t.Fatalf("cached address: %v %v", ips, err)
		}
	}
	if lookups != 1 {
		t.Fatalf("positive cache: got %d lookups; want 1", lookups)
	}
	now = now.Add(time.Nanosecond)
	for _, elapsed := range []time.Duration{0, time.Minute, 59*time.Minute - time.Nanosecond} {
		now = now.Add(elapsed)
		if _, err := cache.resolve(context.Background(), "drops.example"); !errors.Is(err, dnsErr) {
			t.Fatalf("DNS error hidden: %v", err)
		}
	}
	if lookups != 2 {
		t.Fatalf("negative cache: got %d lookups; want 2", lookups)
	}
	now = now.Add(time.Nanosecond)
	ips, err := cache.resolve(context.Background(), "drops.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "2001:db8::1" || lookups != 3 {
		t.Fatalf("DNS recovery: ips=%v error=%v lookups=%d", ips, err, lookups)
	}
}

func TestDropHTTPDNSCacheAddressFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	cache := &dropHTTPDNSCache{
		now: time.Now,
		lookup: func(context.Context, string) ([]net.IPAddr, error) {
			lookups++
			return []net.IPAddr{{IP: net.ParseIP("::1")}, {IP: net.ParseIP("127.0.0.1")}}, nil
		},
	}
	conn, err := cache.dialContext(context.Background(), "tcp", "drops.example:"+port)
	if err != nil {
		t.Fatalf("unreachable IPv6 address prevented IPv4 fallback: %v", err)
	}
	conn.Close()
	conn, err = cache.dialContext(context.Background(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if lookups != 1 {
		t.Fatalf("IP literal caused a DNS lookup: %d", lookups)
	}
}

func TestDropHTTPDNSCacheCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cache := &dropHTTPDNSCache{
		now: time.Now,
		lookup: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			cancel()
			return nil, ctx.Err()
		},
	}
	if _, err := cache.resolve(ctx, "drops.example"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation hidden: %v", err)
	}
	cache.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	if _, err := cache.resolve(context.Background(), "drops.example"); err != nil {
		t.Fatalf("canceled lookup poisoned cache: %v", err)
	}
}

func TestDropHTTPJSONAndLocalLog(t *testing.T) {
	requests := make(chan []byte, 1)
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/firewall/drops" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected request: %s %s %v", r.Method, r.URL, r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		requests <- body
		w.WriteHeader(http.StatusNoContent)
	})
	path := filepath.Join(t.TempDir(), "drops.log")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	policy := &firewall.Policy{Config: firewall.Config{AuditMode: true}, Rules: []firewall.Rule{{ID: "deny\nforged"}}, Generation: 7}
	when := time.Date(2026, 12, 2, 18, 0, 0, 123456789, time.FixedZone("JST", 9*60*60))
	s := &Service{options: meterOptions{firewall: policy}, dropLog: file, dropHTTP: e, logHost: "host"}
	s.export.bootUnixNS = when.UnixNano()
	drop := Drop{Key: Key{Family: 4, Protocol: 6, SourcePort: 0, DestinationPort: 443},
		Rule: 1, Generation: 7, Direction: 1, Reason: 1, TCPFlags: 0x12, Octets: 60}
	copy(drop.Source[:], []byte{10, 0, 0, 2})
	copy(drop.Destination[:], []byte{203, 0, 113, 10})
	readErr := errors.New("drop ring loss")
	m := &dropEventMeter{drops: []Drop{drop}, err: readErr}
	if err := s.logDrops(&observed{iface: Interface{Name: "veth_app"}, meter: m}); !errors.Is(err, readErr) {
		t.Fatalf("drop reader error hidden: %v", err)
	}
	waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 0 })
	var body []byte
	select {
	case body = <-requests:
	case <-time.After(time.Second):
		t.Fatal("HTTP drop request missing")
	}
	var envelope struct {
		SchemaVersion int         `json:"schema_version"`
		Events        []dropEvent `json:"events"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.SchemaVersion != 1 || len(envelope.Events) != 1 {
		t.Fatalf("invalid envelope: %s", body)
	}
	event := envelope.Events[0]
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(event.EventID) ||
		event.Timestamp != "2026-12-02T09:00:00.123456789Z" || event.Hostname != "host" || event.Interface != "veth_app" ||
		event.Action != "WOULD_DROP" || event.Direction != "ingress" || event.IPVersion == nil || *event.IPVersion != 4 ||
		event.Source.IP == nil || *event.Source.IP != "10.0.0.2" || event.Source.Port == nil || *event.Source.Port != 0 ||
		event.Destination.IP == nil || *event.Destination.IP != "203.0.113.10" || event.Destination.Port == nil || *event.Destination.Port != 443 ||
		event.Protocol == nil || *event.Protocol != 6 || event.TCPFlags == nil || strings.Join(*event.TCPFlags, ",") != "SYN,ACK" ||
		event.PacketBytes != 60 || event.RuleID != "deny\nforged" || event.PolicyGeneration != 7 || event.Reason != "rule-deny" {
		t.Fatalf("event differs from contract: %s", body)
	}
	golden := `{"schema_version":1,"events":[{"event_id":"EVENT_ID","timestamp":"2026-12-02T09:00:00.123456789Z",
		"hostname":"host","interface":"veth_app","action":"WOULD_DROP","direction":"ingress","ip_version":4,
		"source":{"ip":"10.0.0.2","port":0},"destination":{"ip":"203.0.113.10","port":443},"protocol":6,
		"tcp_flags":["SYN","ACK"],"packet_bytes":60,"rule_id":"deny\nforged","policy_generation":7,"reason":"rule-deny"}]}`
	var actualJSON, expectedJSON interface{}
	if err := json.Unmarshal(body, &actualJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(golden, "EVENT_ID", event.EventID)), &expectedJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actualJSON, expectedJSON) {
		t.Fatalf("JSON wire shape differs from API contract: %s", body)
	}
	var expected bytes.Buffer
	if err := writeDrop(&expected, "host", Interface{Name: "veth_app"}, policy, drop, time.Unix(0, when.UnixNano())); err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(path)
	if err != nil || string(local) != expected.String() {
		t.Fatalf("local drop log changed: %q, want %q (%v)", local, expected.String(), err)
	}
}

func TestDropHTTPNullableFieldsAndRuleMapping(t *testing.T) {
	for _, tc := range []struct {
		name        string
		drop        Drop
		wantPorts   bool
		wantFlags   bool
		wantUnknown bool
		rule        string
	}{
		{"ipv6-udp", Drop{Key: Key{Family: 6, Protocol: 17}, Direction: 2}, true, false, false, "default"},
		{"icmp", Drop{Key: Key{Family: 4, Protocol: 1, DestinationPort: 0x0800}, Direction: 2}, false, false, false, "default"},
		{"icmp6", Drop{Key: Key{Family: 6, Protocol: 58}, Direction: 2}, false, false, false, "default"},
		{"tcp-no-flags", Drop{Key: Key{Family: 4, Protocol: 6}, Direction: 2}, true, true, false, "default"},
		{"sctp", Drop{Key: Key{Family: 4, Protocol: 132}, Direction: 2}, true, false, false, "default"},
		{"malformed-tcp", Drop{Key: Key{Family: 4, Protocol: 6}, Direction: 2, Reason: 2}, false, false, false, "default"},
		{"unknown-frame", Drop{Direction: 2, Reason: 3}, false, false, true, "default"},
		{"old-generation", Drop{Key: Key{Family: 4}, Direction: 2, Generation: 2, Rule: 1}, false, false, false, "generation:2/rule:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &firewall.Policy{Generation: 3, Rules: []firewall.Rule{{ID: "new-rule"}}}
			details, err := describeDrop(policy, tc.drop)
			if err != nil {
				t.Fatal(err)
			}
			data, err := encodeDropEvent("host", Interface{}, tc.drop, time.Now(), details)
			if err != nil {
				t.Fatal(err)
			}
			var event dropEvent
			if err := json.Unmarshal(data, &event); err != nil {
				t.Fatal(err)
			}
			if (event.IPVersion == nil) != tc.wantUnknown || (event.Protocol == nil) != tc.wantUnknown ||
				(event.Source.IP == nil) != tc.wantUnknown || (event.Destination.IP == nil) != tc.wantUnknown ||
				(event.Source.Port != nil) != tc.wantPorts || (event.Destination.Port != nil) != tc.wantPorts ||
				(event.TCPFlags != nil) != tc.wantFlags || event.RuleID != tc.rule || event.Direction != "egress" || event.Action != "DROP" {
				t.Fatalf("incorrect nullable fields or mapping: %s", data)
			}
			if tc.wantFlags && !bytes.Contains(data, []byte(`"tcp_flags":[]`)) {
				t.Fatalf("empty TCP flags must be [], not null: %s", data)
			}
			if !tc.wantFlags && bytes.Contains(data, []byte(`"tcp_flags"`)) {
				t.Fatalf("unavailable/non-TCP flags must be omitted: %s", data)
			}
			if tc.drop.Family == 6 && (event.Source.IP == nil || *event.Source.IP != "::") {
				t.Fatalf("IPv6 address encoding: %s", data)
			}
		})
	}
}

func TestDropHTTPNewPatternsFromOnePollAreBulkUploaded(t *testing.T) {
	requests := make(chan []dropEvent, 3)
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		var envelope struct {
			Events []dropEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			t.Error(err)
		}
		requests <- envelope.Events
		w.WriteHeader(http.StatusNoContent)
	})
	file, err := os.Create(filepath.Join(t.TempDir(), "drops.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	drops := make([]Drop, 501)
	for i := range drops {
		drops[i] = Drop{
			Key:  Key{Family: 4, Protocol: 6, DestinationPort: uint16(i)},
			Time: uint64(i), Direction: 1, TCPFlags: 2,
		}
	}
	repeat := drops[0]
	repeat.SourcePort = 1234
	drops = append(drops, repeat)
	s := &Service{
		options: meterOptions{firewall: &firewall.Policy{}},
		dropLog: file, dropHTTP: e, logHost: "host",
	}
	if err := s.logDrops(&observed{
		iface: Interface{Name: "veth_app"}, meter: &dropEventMeter{drops: drops},
	}); err != nil {
		t.Fatal(err)
	}
	waitDropHTTP(t, e, func(pending int, lost uint64) bool {
		return pending == 0 && lost == 0
	})
	ids := make(map[string]bool)
	for _, count := range []int{500, 1} {
		select {
		case events := <-requests:
			if len(events) != count {
				t.Fatalf("poll was not bulk uploaded: got %d events, want %d", len(events), count)
			}
			for _, event := range events {
				if ids[event.EventID] {
					t.Fatal("different records reused an event UUID")
				}
				ids[event.EventID] = true
			}
		case <-time.After(time.Second):
			t.Fatal("missing bulk drop request")
		}
	}
	e.mu.Lock()
	known, buffered := len(e.known), len(e.buffered)
	e.mu.Unlock()
	if known != 501 || buffered != 1 {
		t.Fatalf("bulk ingestion changed repeat buffering: known=%d buffered=%d", known, buffered)
	}
}

func TestDropHTTPFailedBatchesAreDiscarded(t *testing.T) {
	for _, status := range []int{http.StatusRequestEntityTooLarge, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			requests := make(chan []byte, 3)
			var attempts atomic.Int32
			e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				requests <- body
				if attempts.Add(1) == 1 {
					w.Header().Set("Retry-After", "2")
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			e.enqueue([][]byte{[]byte(`{"event_id":"first"}`), []byte(`{"event_id":"second"}`)})
			waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 2 })
			if err := e.status(); err == nil || !strings.Contains(err.Error(), "HTTP "+strconv.Itoa(status)) ||
				!strings.Contains(err.Error(), "discarded_events=2") {
				t.Fatalf("HTTP failure not surfaced: %v", err)
			}
			e.enqueue([][]byte{[]byte(`{"event_id":"next"}`)})
			waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 2 })
			first, second := <-requests, <-requests
			if !bytes.Contains(first, []byte(`"first"`)) || !bytes.Contains(first, []byte(`"second"`)) ||
				!bytes.Contains(second, []byte(`"next"`)) || attempts.Load() != 2 {
				t.Fatalf("failed batch was retried or blocked later events: first=%s second=%s attempts=%d", first, second, attempts.Load())
			}
			if err := e.close(time.Now().Add(time.Second)); err == nil || !strings.Contains(err.Error(), "discarded_events=2") {
				t.Fatalf("shutdown hid failed batch: %v", err)
			}
		})
	}
}

func TestDropHTTPBatchLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		size  int
	}{
		{"event-count", 501, 0},
		{"body-bytes", 3, 800000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			accepted := 0
			acceptedRequests := 0
			e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				var batch struct {
					Version int               `json:"schema_version"`
					Events  []json.RawMessage `json:"events"`
				}
				if err := json.Unmarshal(body, &batch); err != nil {
					t.Error(err)
				}
				if batch.Version != 1 || len(batch.Events) == 0 || len(batch.Events) > 500 || len(body) > 2<<20 {
					t.Errorf("invalid batch: events=%d bytes=%d version=%d", len(batch.Events), len(body), batch.Version)
				}
				mu.Lock()
				defer mu.Unlock()
				accepted += len(batch.Events)
				acceptedRequests++
				w.WriteHeader(http.StatusNoContent)
			})
			events := make([][]byte, tc.count)
			for i := range events {
				events[i] = []byte(`{"padding":"` + strings.Repeat("x", tc.size) + `"}`)
			}
			e.enqueue(events)
			waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 0 })
			mu.Lock()
			defer mu.Unlock()
			if accepted != tc.count {
				t.Fatalf("batching lost events: accepted=%d", accepted)
			}
			if acceptedRequests != 2 {
				t.Fatalf("expected exactly two requests at API limits, got %d", acceptedRequests)
			}
		})
	}
}

func TestDropHTTPPermanentErrorsAndRedirects(t *testing.T) {
	for _, status := range []int{200, 302, 400, 401, 403, 413} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			requests := 0
			e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				mu.Unlock()
				w.Header().Set("Location", "/unexpected-redirect")
				w.WriteHeader(status)
			})
			e.enqueue([][]byte{[]byte(`{"event_id":"rejected"}`)})
			waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 1 })
			err := e.status()
			if err == nil || !strings.Contains(err.Error(), "discarded_events=1") {
				t.Fatalf("permanent failure hidden: %v", err)
			}
			mu.Lock()
			if requests != 1 {
				t.Errorf("permanent request was retried or redirected: %d", requests)
			}
			mu.Unlock()
		})
	}
}

func TestDropHTTPOutageAndShutdownDoNotBlockLocalLogging(t *testing.T) {
	started := make(chan struct{})
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		close(started)
		<-r.Context().Done()
	})
	path := filepath.Join(t.TempDir(), "drops.log")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{options: meterOptions{firewall: &firewall.Policy{}}, dropLog: file, dropHTTP: e, logHost: "host"}
	m := &dropEventMeter{drops: []Drop{{Direction: 1}, {Direction: 2}}}
	if err := s.logDrops(&observed{meter: m}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("HTTP worker did not start")
	}
	events := make([][]byte, 4097)
	for i := range events {
		events[i] = []byte(`{}`)
	}
	e.enqueue(events)
	e.enqueue([][]byte{[]byte(strings.Repeat("x", dropHTTPBodyLimit))})
	if err := e.status(); err == nil || !strings.Contains(err.Error(), "discarded_events=1") {
		t.Fatalf("oversized event was hidden: %v", err)
	}
	pollService, _, _, _, _ := testService(t)
	pollService.dropHTTP = e
	if err := pollService.Poll(); err == nil || !strings.Contains(err.Error(), "discarded_events=1") {
		t.Fatalf("HTTP errors were not surfaced through service polling: %v", err)
	}
	m.drops = []Drop{{Direction: 1}}
	if err := s.logDrops(&observed{meter: m}); err != nil {
		t.Fatalf("HTTP outage blocked local logging: %v", err)
	}
	local, err := os.ReadFile(path)
	if err != nil || strings.Count(string(local), ": DROP IF=") != 3 {
		t.Fatalf("HTTP outage lost local drops: %q %v", local, err)
	}
	start := time.Now()
	err = e.close(time.Now().Add(100 * time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "pending_events=4098") || !strings.Contains(err.Error(), "discarded_events=3") {
		t.Fatalf("shutdown discarded queued events silently: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("HTTP shutdown was not bounded: %s", elapsed)
	}
	s.dropHTTP = nil
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDropHTTPTokenAndDisabledExporter(t *testing.T) {
	if e, err := newDropHTTPExporter(firewall.Config{}); e != nil || err != nil {
		t.Fatalf("disabled exporter started: %v %v", e, err)
	}
	c := firewall.Config{DropHTTPURL: "https://api.example.com/drops"}
	for _, token := range []string{"  ", "secret\ninjected", "secret token", "secret\x00token", "secret\r\ntoken"} {
		c.DropHTTPToken = token
		if _, err := newDropHTTPExporter(c); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid token accepted or exposed: %v", err)
		}
	}
	for _, token := range []string{"", "valid-token=="} {
		c.DropHTTPToken = token
		e, err := newDropHTTPExporter(c)
		if err != nil {
			t.Fatal(err)
		}
		if e.token != token {
			t.Error("configured token was not preserved")
		}
		if err := e.close(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDropHTTPSharedBudgetAndRecovery(t *testing.T) {
	for _, budget := range []string{"bytes", "events"} {
		t.Run(budget, func(t *testing.T) {
			e := testDropHTTPQueue()
			event := encodedDrop{event: []byte(`{"event_id":"retained"}`)}
			if budget == "bytes" {
				e.maxBytes = 5 * len(event.event)
			} else {
				e.maxEvents = 5
			}
			e.recordEvents([]encodedDrop{event, event, event})
			if len(e.pending) != 1 || len(e.buffered) != 2 {
				t.Fatal("buffer flushed before the pressure threshold")
			}
			inFlight, _ := e.batch(500)
			repeats := make([]encodedDrop, 10000)
			for i := range repeats {
				repeats[i] = event
			}
			e.recordEvents(repeats)
			if len(e.pending) != 5 || len(e.buffered) != 0 || e.queuedBytes != 5*len(event.event) || e.lost != 9998 {
				t.Fatalf("shared budget not enforced: pending=%d buffered=%d bytes=%d lost=%d", len(e.pending), len(e.buffered), e.queuedBytes, e.lost)
			}
			if got, _ := e.batch(500); !reflect.DeepEqual(got, inFlight) {
				t.Fatal("pressure changed the in-flight batch or mixed window groups")
			}
			if err := e.status(); err == nil || !strings.Contains(err.Error(), "discarded_events=9998") ||
				!strings.Contains(err.Error(), "overflow_policy=drop-newest") {
				t.Fatalf("overflow was not explicitly reported: %v", err)
			}
			e.complete(inFlight, nil)
			buffered, _ := e.batch(500)
			if len(buffered) != 4 {
				t.Fatalf("early flush lost accepted repeats: %d", len(buffered))
			}
			e.complete(buffered, errors.New("permanent rejection"))
			if e.queuedBytes != 0 || e.lost != 10002 {
				t.Fatalf("completion did not release the budget or report rejection: bytes=%d lost=%d", e.queuedBytes, e.lost)
			}
			e.recordEvents([]encodedDrop{event})
			e.flushDueLocked(e.nextFlush)
			recovered, _ := e.batch(500)
			if len(recovered) != 1 || e.queuedBytes != len(event.event) {
				t.Fatal("delivery did not recover after capacity was released")
			}
			e.complete(recovered, nil)
			if e.queuedBytes != 0 {
				t.Fatal("hourly flush double-counted the accepted event")
			}
		})
	}
}

func TestDropHTTPBudgetDuringReceiverOutage(t *testing.T) {
	requests := make(chan []byte, 3)
	release := make(chan struct{})
	var attempts atomic.Int32
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		requests <- body
		if attempts.Add(1) == 1 {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	e.mu.Lock()
	e.maxEvents = 5
	e.mu.Unlock()
	receive := func() []byte {
		t.Helper()
		select {
		case body := <-requests:
			return body
		case <-time.After(3 * time.Second):
			t.Fatal("missing HTTP request")
			return nil
		}
	}
	e.recordEvents([]encodedDrop{{event: []byte(`{"event_id":"first"}`)}})
	first := receive()
	repeats := make([]encodedDrop, 10000)
	for i := range repeats {
		repeats[i].event = []byte(`{"event_id":"repeat-` + strconv.Itoa(i) + `"}`)
	}
	e.recordEvents(repeats)
	e.mu.Lock()
	pending, buffered, lost := len(e.pending), len(e.buffered), e.lost
	e.mu.Unlock()
	close(release)
	if pending != 5 || buffered != 0 || lost != 9996 {
		t.Fatalf("outage exceeded the budget or silently lost events: pending=%d buffered=%d lost=%d", pending, buffered, lost)
	}
	if !bytes.Contains(first, []byte(`"first"`)) {
		t.Fatalf("unexpected first request: %s", first)
	}
	var envelope struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(receive(), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Events) != 4 {
		t.Fatalf("accepted repeats were lost: %d", len(envelope.Events))
	}
	for i, event := range envelope.Events {
		if !bytes.Equal(event, repeats[i].event) {
			t.Fatalf("overflow did not preserve the oldest queued events: %s", event)
		}
	}
	waitDropHTTP(t, e, func(pending int, lost uint64) bool {
		return pending == 0 && lost == 9997
	})
	e.mu.Lock()
	queuedBytes := e.queuedBytes
	e.mu.Unlock()
	if queuedBytes != 0 {
		t.Fatalf("recovered receiver did not release capacity: %d bytes", queuedBytes)
	}
	if err := e.status(); err == nil || !strings.Contains(err.Error(), "discarded_events=9997") {
		t.Fatalf("recovery hid overflow loss: %v", err)
	}
}

func TestDropHTTPEarlyFlushToHealthyReceiver(t *testing.T) {
	for _, budget := range []string{"bytes", "events"} {
		t.Run(budget, func(t *testing.T) {
			requests := make(chan [][]byte, 1)
			e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				var envelope struct {
					Events []json.RawMessage `json:"events"`
				}
				if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
					t.Error(err)
				}
				events := make([][]byte, len(envelope.Events))
				for i, event := range envelope.Events {
					events[i] = event
				}
				requests <- events
				w.WriteHeader(http.StatusNoContent)
			})
			event := encodedDrop{event: []byte(`{"event_id":"original","timestamp":"2026-12-17T00:00:00Z"}`)}
			e.mu.Lock()
			if budget == "bytes" {
				e.maxBytes = 5 * len(event.event)
			} else {
				e.maxEvents = 5
			}
			nextFlush := e.nextFlush
			e.mu.Unlock()
			checkRequest := func(count int) {
				t.Helper()
				select {
				case events := <-requests:
					if len(events) != count {
						t.Fatalf("expected %d events, got %d", count, len(events))
					}
					for _, got := range events {
						if !bytes.Equal(got, event.event) {
							t.Fatalf("early flush changed the encoded event: %s", got)
						}
					}
				case <-time.After(time.Second):
					t.Fatal("buffer was not sent near the memory budget")
				}
				waitDropHTTP(t, e, func(pending int, lost uint64) bool {
					return pending == 0 && lost == 0
				})
			}
			e.recordEvents([]encodedDrop{event})
			checkRequest(1)
			for i := 0; i < 100; i++ {
				e.recordEvents([]encodedDrop{event, event, event, event})
				checkRequest(4)
			}
			e.mu.Lock()
			queuedBytes, buffered, sameHour := e.queuedBytes, len(e.buffered), e.nextFlush.Equal(nextFlush)
			e.mu.Unlock()
			if queuedBytes != 0 || buffered != 0 || !sameHour {
				t.Fatalf("early flush retained payloads or moved the hourly deadline: bytes=%d buffered=%d sameHour=%v", queuedBytes, buffered, sameHour)
			}
			e.recordEvents([]encodedDrop{event})
			if err := e.close(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			checkRequest(1)
		})
	}
}

func TestDropHTTPPatternCacheEvictsOldest(t *testing.T) {
	e := testDropHTTPQueue()
	e.maxPatterns = 2
	for i := 0; i < 1000; i++ {
		pattern := dropPattern{generation: uint32(i)}
		event := encodedDrop{event: []byte(`{}`), pattern: pattern}
		e.recordEvents([]encodedDrop{event, event})
		if len(e.known) > 2 || len(e.knownOrder) > 2 || len(e.pending) != 1 || len(e.buffered) != 1 || e.lost != 0 {
			t.Fatalf("pattern churn exceeded the cache or lost events: known=%d order=%d pending=%d buffered=%d lost=%d",
				len(e.known), len(e.knownOrder), len(e.pending), len(e.buffered), e.lost)
		}
		e.flushBufferedLocked()
		for len(e.pending) > 0 {
			batch, _ := e.batch(500)
			e.complete(batch, nil)
		}
	}
	if _, ok := e.known[dropPattern{generation: 997}]; ok {
		t.Fatal("oldest pattern was not evicted")
	}
	if _, ok := e.known[dropPattern{generation: 998}]; !ok {
		t.Fatal("cache eviction did not preserve the next oldest pattern")
	}
	e.recordEvents([]encodedDrop{{event: []byte(`{}`), pattern: dropPattern{generation: 997}}})
	if len(e.pending) != 1 || len(e.buffered) != 0 || e.lost != 0 {
		t.Fatal("evicted pattern was not relearned and sent immediately")
	}
}

func TestDropHTTPBudgetDoesNotLearnRejectedPatterns(t *testing.T) {
	e := testDropHTTPQueue()
	e.maxBytes = len(`{}`)
	rejected := encodedDrop{event: []byte(`{"too":"large"}`), pattern: dropPattern{generation: 1}}
	e.recordEvents([]encodedDrop{rejected})
	if len(e.known) != 0 || e.queuedBytes != 0 || e.lost != 1 {
		t.Fatal("over-budget event consumed capacity or learned a pattern")
	}
	e.enqueue([][]byte{[]byte(`{}`), []byte(`{}`)})
	if len(e.pending) != 1 || e.queuedBytes != 2 || e.lost != 2 {
		t.Fatal("direct enqueue bypassed the byte budget")
	}
	e.stopping = true
	e.recordEvents([]encodedDrop{{event: []byte(`{}`)}})
	if e.lost != 3 || !strings.Contains(e.status().Error(), "shutting down") {
		t.Fatal("shutdown admission failure was hidden")
	}
}

func TestDropHTTPReportIntervals(t *testing.T) {
	start := time.Now()
	seen := make(map[time.Duration]bool)
	for i := 0; i < 100; i++ {
		interval := nextDropHTTPFlush(start).Sub(start)
		if interval < time.Hour/2 || interval > time.Hour {
			t.Fatalf("report interval outside 30-60 minutes: %v", interval)
		}
		seen[interval] = true
	}
	if len(seen) < 2 {
		t.Fatal("report interval did not vary")
	}

	e := testDropHTTPQueue()
	e.nextFlush = start
	late := start.Add(3 * time.Hour)
	e.flushDueLocked(late)
	if interval := e.nextFlush.Sub(late); interval < time.Hour/2 || interval > time.Hour {
		t.Fatalf("late flush did not schedule a fresh interval: %v", interval)
	}
}

func TestDropHTTPReportOccurrences(t *testing.T) {
	start := time.Now()
	e := testDropHTTPQueue()
	e.nextFlush = start.Add(time.Hour)
	iface := Interface{Name: "veth_app"}
	drop := Drop{Key: Key{Family: 4, Protocol: 6, SourcePort: 1234, DestinationPort: 443},
		Direction: 1, TCPFlags: 2, Octets: 60}
	details, err := describeDrop(&firewall.Policy{}, drop)
	if err != nil {
		t.Fatal(err)
	}
	e.record("host", iface, drop, start, details)
	first, _ := e.batch(500)
	if len(first) != 1 {
		t.Fatal("first occurrence was not queued immediately")
	}
	e.complete(first, nil)
	drop.SourcePort++
	drop.Octets++
	e.record("host", iface, drop, start.Add(time.Minute), details)
	e.record("host", iface, drop, start.Add(2*time.Minute), details)
	if len(e.pending) != 0 || len(e.buffered) != 2 || len(e.known) != 1 {
		t.Fatalf("repeats were not buffered by pattern: pending=%d buffered=%d known=%d", len(e.pending), len(e.buffered), len(e.known))
	}
	e.flushDueLocked(start.Add(time.Hour - time.Nanosecond))
	if len(e.pending) != 0 {
		t.Fatal("hour flushed early")
	}
	e.flushDueLocked(start.Add(time.Hour))
	hourOne, _ := e.batch(500)
	if len(hourOne) != 2 || len(e.buffered) != 0 || len(e.known) != 1 {
		t.Fatal("hour flush did not clear occurrences while retaining known patterns")
	}
	ids := make(map[string]bool)
	for i, raw := range append(first, hourOne...) {
		var event dropEvent
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatal(err)
		}
		if ids[event.EventID] || event.Timestamp != start.Add(time.Duration(i)*time.Minute).UTC().Format(time.RFC3339Nano) {
			t.Fatalf("occurrence lost original timestamp or unique UUID: %s", raw)
		}
		ids[event.EventID] = true
	}
	e.record("host", iface, drop, start.Add(time.Hour+time.Minute), details)
	e.flushDueLocked(e.nextFlush)
	// Keep hour one queued while the next window is flushed.
	if queued, _ := e.batch(500); !reflect.DeepEqual(queued, hourOne) {
		t.Fatal("new hour changed the queued batch or mixed hourly windows")
	}
	e.complete(hourOne, nil)
	hourTwo, _ := e.batch(500)
	if len(hourTwo) != 1 {
		t.Fatalf("second hour included historical counts: %d events", len(hourTwo))
	}
	e.complete(hourTwo, nil)
	e.flushDueLocked(e.nextFlush)
	if len(e.pending) != 0 {
		t.Fatal("empty hour replayed previous occurrences")
	}
	restarted := testDropHTTPQueue()
	restarted.record("host", iface, drop, start, details)
	if len(restarted.pending) != 1 {
		t.Fatal("restart did not relearn first occurrence")
	}
}

func TestDropHTTPPatternIdentity(t *testing.T) {
	base := Drop{Key: Key{Family: 4, Protocol: 6, SourcePort: 1234, DestinationPort: 443},
		TCPFlags: 2, Generation: 1}
	details := dropDetails{action: "DROP", direction: "ingress", rule: "deny", reason: "rule-deny"}
	iface := Interface{Name: "veth_app"}
	pattern := patternForDrop(iface, base, details)
	for _, change := range []func(*Drop){
		func(d *Drop) { d.SourcePort++ },
		func(d *Drop) { d.Octets++ },
		func(d *Drop) { d.Time++ },
		func(d *Drop) { d.TOS++ },
	} {
		drop := base
		change(&drop)
		if patternForDrop(iface, drop, details) != pattern {
			t.Fatal("per-occurrence fields changed pattern identity")
		}
	}
	for _, change := range []func(*Drop, *Interface, *dropDetails){
		func(d *Drop, _ *Interface, _ *dropDetails) { d.Source[0]++ },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.Destination[0]++ },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.DestinationPort++ },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.Protocol++ },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.Family = 6 },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.TCPFlags++ },
		func(d *Drop, _ *Interface, _ *dropDetails) { d.Generation++ },
		func(_ *Drop, i *Interface, _ *dropDetails) { i.Name += "_other" },
		func(_ *Drop, _ *Interface, d *dropDetails) { d.action = "WOULD_DROP" },
		func(_ *Drop, _ *Interface, d *dropDetails) { d.direction = "egress" },
		func(_ *Drop, _ *Interface, d *dropDetails) { d.rule = "other" },
		func(_ *Drop, _ *Interface, d *dropDetails) { d.reason = "default-deny" },
		func(_ *Drop, _ *Interface, d *dropDetails) { d.stateReason = "idle-expired" },
	} {
		drop, iface, details := base, iface, details
		change(&drop, &iface, &details)
		if patternForDrop(iface, drop, details) == pattern {
			t.Fatal("distinct drop pattern was treated as known")
		}
	}
}

func TestDropHTTPWorkerFlushesHourAndPartialShutdown(t *testing.T) {
	requests := make(chan []dropEvent, 3)
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		var envelope struct {
			Events []dropEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			t.Error(err)
		}
		requests <- envelope.Events
		w.WriteHeader(http.StatusNoContent)
	})
	receive := func() dropEvent {
		t.Helper()
		select {
		case events := <-requests:
			if len(events) != 1 {
				t.Fatalf("expected one occurrence, got %d", len(events))
			}
			return events[0]
		case <-time.After(time.Second):
			t.Fatal("missing drop upload")
			return dropEvent{}
		}
	}
	start := time.Now()
	drop := Drop{Key: Key{Family: 4, Protocol: 6}, Direction: 1, TCPFlags: 2}
	details, err := describeDrop(&firewall.Policy{}, drop)
	if err != nil {
		t.Fatal(err)
	}
	e.record("host", Interface{Name: "veth_app"}, drop, start, details)
	first := receive()
	waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 })
	e.record("host", Interface{Name: "veth_app"}, drop, start.Add(time.Minute), details)
	e.mu.Lock()
	pending, buffered := len(e.pending), len(e.buffered)
	e.nextFlush = time.Now().Add(100 * time.Millisecond)
	e.mu.Unlock()
	if pending != 0 || buffered != 1 {
		t.Fatal("known occurrence was not buffered")
	}
	e.notify()
	second := receive()
	if second.EventID == first.EventID || second.Timestamp != start.Add(time.Minute).UTC().Format(time.RFC3339Nano) {
		t.Fatal("hourly worker changed occurrence identity or timestamp")
	}
	waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 })
	e.record("host", Interface{Name: "veth_app"}, drop, start.Add(2*time.Minute), details)
	if err := e.close(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	third := receive()
	if third.EventID == second.EventID || third.Timestamp != start.Add(2*time.Minute).UTC().Format(time.RFC3339Nano) {
		t.Fatal("shutdown did not deliver the partial hour unchanged")
	}
}

func TestDropHTTPExactBodyLimit(t *testing.T) {
	e := testDropHTTPQueue()
	size := (2 << 20) - len(dropHTTPPrefix) - len(dropHTTPSuffix)
	event := []byte(`{"padding":"` + strings.Repeat("x", size-len(`{"padding":""}`)) + `"}`)
	e.enqueue([][]byte{event, append(append([]byte(nil), event...), ' ')})
	batch, _ := e.batch(500)
	if len(batch) != 1 || len(dropHTTPPrefix)+len(batch[0])+len(dropHTTPSuffix) != 2<<20 || e.lost != 1 {
		t.Fatalf("2 MiB boundary not enforced exactly: events=%d lost=%d", len(batch), e.lost)
	}
}

type dropHTTPLostAcknowledgement struct {
	transport http.RoundTripper
	attempts  atomic.Int32
}

func (c *dropHTTPLostAcknowledgement) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := c.transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if c.attempts.Add(1) == 1 {
		if err := response.Body.Close(); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
	return response, nil
}

func TestDropHTTPLostAcknowledgementIsNotRetried(t *testing.T) {
	requests := make(chan string, 3)
	e := testDropHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		requests <- string(body)
		w.WriteHeader(http.StatusNoContent)
	})
	transport := &dropHTTPLostAcknowledgement{transport: e.client.Transport}
	e.client.Transport = transport
	e.enqueue([][]byte{[]byte(`{"event_id":"lost-ack"}`)})
	waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 1 })
	if err := e.status(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("network error hidden: %v", err)
	}
	e.enqueue([][]byte{[]byte(`{"event_id":"next"}`)})
	waitDropHTTP(t, e, func(pending int, lost uint64) bool { return pending == 0 && lost == 1 })
	first, second := <-requests, <-requests
	if !strings.Contains(first, `"lost-ack"`) || !strings.Contains(second, `"next"`) || transport.attempts.Load() != 2 {
		t.Fatalf("lost acknowledgement caused a retry or blocked later events: first=%s second=%s attempts=%d",
			first, second, transport.attempts.Load())
	}
}
