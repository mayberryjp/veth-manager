package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const labelKey = "host-veth-name"

type mapping struct {
	ContainerID   string `json:"container_id"`
	Container     string `json:"container"`
	Network       string `json:"network"`
	NetworkID     string `json:"network_id"`
	Bridge        string `json:"bridge"`
	Namespace     string `json:"namespace,omitempty"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
	Interface     string `json:"interface"`
	IfIndex       int    `json:"ifindex"`
	RequestedName string `json:"requested_name"`
	Status        string `json:"status"`
	Error         string `json:"error,omitempty"`
	NamingWarning string `json:"naming_warning,omitempty"`
	VNStatStatus  string `json:"vnstat_status,omitempty"`
	VNStatError   string `json:"vnstat_error,omitempty"`
	StaticFDB     bool   `json:"static_fdb_requested,omitempty"`
}

type snapshot struct {
	UpdatedAt       time.Time `json:"updated_at"`
	Mode            string    `json:"mode"`
	DryRun          bool      `json:"dry_run"`
	Mappings        []mapping `json:"mappings"`
	RenamingEnabled bool      `json:"renaming_enabled"`
}

type reconciler struct {
	docker          dockerAPI
	links           linkAPI
	mode            string
	dryRun          bool
	vnstat          *vnstatClient
	disableRenaming bool
	staticFDB       bool
	fdb             *staticFDBManager
}

type candidate struct {
	record     int
	c          container
	ep         endpoint
	pid        int
	parent     string
	dhcpBridge bool
}

func (p candidate) target(inner, host []link, bridge string) (link, error) {
	if p.pid > 0 {
		return findMacvlan(inner, host, p.ep.MacAddress, p.parent)
	}
	return findPeer(inner, host, p.ep.MacAddress, bridge)
}

func validName(name string) error {
	if len(name) < 1 || len(name) > 15 {
		return fmt.Errorf("interface name %q must contain 1-15 ASCII characters", name)
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.') {
			return fmt.Errorf("interface name %q contains unsupported characters; use letters, digits, _, - or .", name)
		}
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	return nil
}

func desiredName(c container, networkName string) (string, bool, error) {
	if name, ok := c.Config.Labels[labelKey+"."+networkName]; ok {
		return name, true, validName(name)
	}
	base, ok := c.Config.Labels[labelKey]
	if !ok {
		return "", false, nil
	}
	if err := validName(base); err != nil {
		return base, true, err
	}
	if len(c.NetworkSettings.Networks) == 1 {
		return base, true, nil
	}
	// Hash the network name, not its ID, so recreation preserves the requested name.
	hash := sha256.Sum256([]byte(networkName))
	if len(base) > 8 {
		base = base[:8]
	}
	return base + "-" + hex.EncodeToString(hash[:3]), true, nil
}

func networkKind(n network) string {
	if isDHCPNetwork(n) {
		switch n.Options["mode"] {
		case "", "bridge":
			return "bridge"
		case "macvlan":
			return "macvlan"
		}
	}
	return n.Driver
}

func isDHCPNetwork(n network) bool {
	return strings.HasPrefix(n.Driver, "ghcr.io/claymore666/docker-net-dhcp:")
}

func bridgeName(n network) (string, error) {
	if networkKind(n) != "bridge" {
		return "", fmt.Errorf("unsupported network driver %q", n.Driver)
	}
	if n.Driver != "bridge" {
		if name := n.Options["bridge"]; name != "" {
			return name, nil
		}
		return "", fmt.Errorf("DHCP bridge network has no bridge interface configured")
	}
	if name := n.Options["com.docker.network.bridge.name"]; name != "" {
		return name, nil
	}
	if n.Options["com.docker.network.bridge.default_bridge"] == "true" {
		return "docker0", nil
	}
	if len(n.ID) < 12 {
		return "", fmt.Errorf("invalid bridge network ID %q", n.ID)
	}
	return "br-" + n.ID[:12], nil
}

func (r reconciler) run(ctx context.Context) (snapshot, error) {
	result := snapshot{UpdatedAt: time.Now().UTC(), Mode: r.mode, DryRun: r.dryRun, Mappings: []mapping{}, RenamingEnabled: !r.disableRenaming}
	ids, err := r.docker.containers(ctx)
	if err != nil {
		return result, err
	}
	sort.Strings(ids)
	var problems []error
	fail := func(i int, err error) {
		m := &result.Mappings[i]
		m.Status, m.Error = "error", err.Error()
		problems = append(problems, fmt.Errorf("%s/%s: %w", m.Container, m.Network, err))
	}
	host, err := r.links.host(ctx)
	if err != nil {
		return result, err
	}
	var candidates []candidate
	for _, id := range ids {
		c, err := r.docker.inspect(ctx, id)
		if err != nil {
			result.Mappings = append(result.Mappings, mapping{ContainerID: id, Container: id})
			fail(len(result.Mappings)-1, err)
			continue
		}
		if !c.State.Running || c.State.Pid <= 0 {
			continue
		}
		// Host/shared namespaces do not have a private endpoint that this container owns.
		if c.HostConfig.NetworkMode == "host" || strings.HasPrefix(c.HostConfig.NetworkMode, "container:") {
			continue
		}
		names := make([]string, 0, len(c.NetworkSettings.Networks))
		for name := range c.NetworkSettings.Networks {
			names = append(names, name)
		}
		sort.Strings(names)
		var inner []link
		var innerErr error
		loaded := false
		for _, name := range names {
			desired, managed, nameErr := desiredName(c, name)
			if !managed {
				continue
			}
			ep := c.NetworkSettings.Networks[name]
			i := len(result.Mappings)
			result.Mappings = append(result.Mappings, mapping{
				ContainerID: c.ID, Container: strings.TrimPrefix(c.Name, "/"),
				Network: name, NetworkID: ep.NetworkID, IPv4: ep.IPAddress,
				IPv6: ep.GlobalIPv6Address, RequestedName: desired,
			})
			if nameErr != nil {
				fail(i, nameErr)
				continue
			}
			n, err := r.docker.network(ctx, ep.NetworkID)
			if err != nil {
				fail(i, err)
				continue
			}
			plan := candidate{record: i, c: c, ep: ep}
			switch networkKind(n) {
			case "bridge":
				bridge, err := bridgeName(n)
				if err != nil {
					fail(i, err)
					continue
				}
				result.Mappings[i].Bridge = bridge
				result.Mappings[i].Namespace = "host"
				plan.dhcpBridge = n.Driver != "bridge"
			case "macvlan":
				plan.pid, plan.parent = c.State.Pid, n.Options["parent"]
				result.Mappings[i].Namespace = "container"
			default:
				result.Mappings[i].Status = "skipped"
				result.Mappings[i].Error = "unsupported network driver: " + n.Driver
				continue
			}
			if !loaded {
				inner, innerErr = r.links.namespace(ctx, c.State.Pid)
				loaded = true
			}
			if innerErr != nil {
				fail(i, innerErr)
				continue
			}
			h, err := plan.target(inner, host, result.Mappings[i].Bridge)
			if err != nil {
				fail(i, err)
				continue
			}
			result.Mappings[i].Interface, result.Mappings[i].IfIndex = h.Name, h.Index
			candidates = append(candidates, plan)
		}
	}
	claims := map[string]int{}
	for _, m := range result.Mappings {
		if m.RequestedName != "" {
			claims[m.RequestedName]++
		}
	}
	var desiredFDB []staticFDBEntry
	fdbPlans := make(map[string]candidate)
	for _, plan := range candidates {
		m := &result.Mappings[plan.record]
		if !r.disableRenaming && claims[m.RequestedName] != 1 {
			fail(plan.record, fmt.Errorf("name %q requested by multiple endpoints; refusing all claimants", m.RequestedName))
			continue
		}
		if err := r.apply(ctx, plan, m); err != nil {
			fail(plan.record, err)
			continue
		}
		if r.staticFDB && plan.pid == 0 {
			entry, err := r.staticFDBEntry(ctx, plan, m)
			if err != nil {
				problems = append(problems, fmt.Errorf("%s/%s static FDB: %w", m.Container, m.Network, err))
				continue
			}
			m.StaticFDB = true
			desiredFDB = append(desiredFDB, entry)
			fdbPlans[entry.key()] = plan
		}
	}
	if r.fdb != nil {
		validate := func(ctx context.Context, expected staticFDBEntry) error {
			plan, ok := fdbPlans[expected.key()]
			if !ok {
				return fmt.Errorf("static FDB endpoint no longer selected")
			}
			actual, err := r.staticFDBEntry(ctx, plan, &result.Mappings[plan.record])
			if err != nil {
				return err
			}
			if !sameStaticFDBEntry(expected, actual) {
				return fmt.Errorf("static FDB endpoint changed during reconciliation")
			}
			return nil
		}
		problems = append(problems, r.fdb.sync(ctx, desiredFDB, len(problems) == 0, r.dryRun, validate))
	} else if len(desiredFDB) != 0 {
		problems = append(problems, fmt.Errorf("static FDB manager is unavailable"))
	}
	if r.vnstat != nil {
		problems = append(problems, r.vnstat.sync(ctx, result.Mappings, r.dryRun))
	}
	return result, errors.Join(problems...)
}

func (r reconciler) staticFDBEntry(ctx context.Context, plan candidate, m *mapping) (staticFDBEntry, error) {
	current, err := r.docker.inspect(ctx, plan.c.ID)
	if err != nil {
		return staticFDBEntry{}, err
	}
	endpoint, ok := current.NetworkSettings.Networks[m.Network]
	name, managed, nameErr := desiredName(current, m.Network)
	if !ok || !managed || nameErr != nil || name != m.RequestedName ||
		current.ID != plan.c.ID || !current.State.Running ||
		current.State.Pid != plan.c.State.Pid || current.HostConfig.NetworkMode != plan.c.HostConfig.NetworkMode ||
		endpoint != plan.ep {
		return staticFDBEntry{}, fmt.Errorf("container endpoint or management label changed during reconciliation")
	}
	inner, err := r.links.namespace(ctx, current.State.Pid)
	if err != nil {
		return staticFDBEntry{}, err
	}
	host, err := r.links.host(ctx)
	if err != nil {
		return staticFDBEntry{}, err
	}
	port, err := plan.target(inner, host, m.Bridge)
	if err != nil {
		return staticFDBEntry{}, err
	}
	if port.Index != m.IfIndex || port.Name != m.Interface {
		return staticFDBEntry{}, fmt.Errorf("bridge port changed during reconciliation")
	}
	bridgeIndex := 0
	for _, item := range host {
		if item.Name == m.Bridge && item.Info.Kind == "bridge" {
			bridgeIndex = item.Index
		}
	}
	entry := staticFDBEntry{
		ContainerID: current.ID, NetworkID: endpoint.NetworkID, EndpointID: endpoint.EndpointID,
		Bridge: m.Bridge, BridgeIndex: bridgeIndex, Port: port, MAC: endpoint.MacAddress,
	}
	if err := validStaticFDBEntry(entry); err != nil {
		return staticFDBEntry{}, err
	}
	return entry, nil
}

func (r reconciler) apply(ctx context.Context, plan candidate, m *mapping) error {
	current, err := r.docker.inspect(ctx, plan.c.ID)
	if err != nil {
		return err
	}
	ep, ok := current.NetworkSettings.Networks[m.Network]
	if !current.State.Running || current.State.Pid != plan.c.State.Pid || !ok ||
		current.HostConfig.NetworkMode != plan.c.HostConfig.NetworkMode ||
		ep.EndpointID != plan.ep.EndpointID || ep.NetworkID != plan.ep.NetworkID ||
		ep.MacAddress != plan.ep.MacAddress {
		return fmt.Errorf("container endpoint changed during reconciliation; will retry")
	}
	inner, err := r.links.namespace(ctx, current.State.Pid)
	if err != nil {
		return err
	}
	host, err := r.links.host(ctx)
	if err != nil {
		return err
	}
	h, err := plan.target(inner, host, m.Bridge)
	if err != nil {
		return err
	}
	if h.Index != m.IfIndex || h.Name != m.Interface {
		return fmt.Errorf("%s interface changed during reconciliation; will retry", m.Namespace)
	}
	if r.disableRenaming {
		m.Status = "monitored"
		return nil
	}
	if r.mode == "primary-repair" && plan.pid == 0 {
		backend, ok := r.links.(repairAPI)
		if !ok {
			return fmt.Errorf("link backend does not support controlled primary repair")
		}
		var stale *link
		staleName := ""
		for _, other := range host {
			if !ownsName(other, m.RequestedName) || other.Index == h.Index {
				continue
			}
			if !plan.dhcpBridge || other.Name != m.RequestedName || stale != nil {
				return fmt.Errorf("name %q belongs to another interface; refusing unsafe repair", m.RequestedName)
			}
			staleName, err = staleDHCPName(host, h, other, ep.MacAddress)
			if err != nil {
				return fmt.Errorf("name %q: %w", m.RequestedName, err)
			}
			copy := other
			stale = &copy
		}
		validate := func(ctx context.Context, expected link) error {
			latest, err := r.docker.inspect(ctx, plan.c.ID)
			if err != nil {
				return err
			}
			endpoint, exists := latest.NetworkSettings.Networks[m.Network]
			if !latest.State.Running || latest.State.Pid != current.State.Pid || !exists ||
				latest.HostConfig.NetworkMode != current.HostConfig.NetworkMode || endpoint != ep {
				return fmt.Errorf("container endpoint changed during primary repair")
			}
			inside, err := r.links.namespace(ctx, current.State.Pid)
			if err != nil {
				return err
			}
			outside, err := r.links.host(ctx)
			if err != nil {
				return err
			}
			actual, err := plan.target(inside, outside, m.Bridge)
			if err != nil || !sameLink(actual, expected) {
				return fmt.Errorf("live peer identity changed during primary repair: %v", err)
			}
			return nil
		}
		if h.Name == m.RequestedName && hasFlag(h, "UP") {
			m.Status = "unchanged"
			return nil
		}
		if len(h.Flags) == 0 {
			return fmt.Errorf("interface flags unavailable; refusing primary repair")
		}
		if r.dryRun {
			m.Status = "would-change"
			return nil
		}
		if !hasFlag(h, "UP") {
			h.Flags = append(append([]string{}, h.Flags...), "UP")
		}
		changed, err := repairPrimary(ctx, backend, h, m.RequestedName, stale, staleName, ep.MacAddress, validate)
		if err != nil {
			return fmt.Errorf("controlled primary repair: %w", err)
		}
		outside, err := r.links.host(ctx)
		if err != nil {
			return err
		}
		for _, actual := range outside {
			if sameLink(actual, changed) && hasFlag(actual, "UP") {
				m.Interface, m.Status = changed.Name, "applied"
				return nil
			}
		}
		return fmt.Errorf("primary name applied but UP state was not verified; will retry")
	}
	available := host
	if plan.pid > 0 {
		available = inner
	}
	mode := r.mode
	if mode == "auto" || mode == "primary-repair" {
		mode = "alternative"
	}
	for _, other := range available {
		if ownsName(other, m.RequestedName) && other.Index != h.Index {
			if r.mode == "auto" && plan.pid == 0 && r.vnstat != nil {
				m.Status = "monitored"
				m.NamingWarning = fmt.Sprintf("name %q is owned by interface %q (ifindex %d); monitoring live interface %q without modifying the conflicting link", m.RequestedName, other.Name, other.Index, h.Name)
				return nil
			}
			return fmt.Errorf("name %q is already owned by interface %q (ifindex %d); target is %q (ifindex %d)",
				m.RequestedName, other.Name, other.Index, h.Name, h.Index)
		}
	}
	if h.Name == m.RequestedName || mode == "alternative" && ownsName(h, m.RequestedName) {
		m.Status = "unchanged"
		return nil
	}
	if ownsName(h, m.RequestedName) {
		return fmt.Errorf("requested primary name is already an alternative name on this interface; remove it manually first")
	}
	if r.dryRun {
		m.Status = "would-change"
		return nil
	}
	if err := r.links.apply(ctx, plan.pid, h.Name, m.RequestedName, mode); err != nil {
		if r.mode == "auto" && plan.pid == 0 && r.vnstat != nil {
			m.Status, m.NamingWarning = "monitored", fmt.Sprintf("alternative naming failed; monitoring live interface instead: %v", err)
			return nil
		}
		return fmt.Errorf("apply %s name (links are never taken down; UP links commonly reject primary renames): %w", r.mode, err)
	}
	var after []link
	if plan.pid > 0 {
		after, err = r.links.namespace(ctx, plan.pid)
	} else {
		after, err = r.links.host(ctx)
	}
	if err != nil {
		return fmt.Errorf("name command succeeded but verification failed: %w", err)
	}
	for _, changed := range after {
		if changed.Index == h.Index && changed.Peer == h.Peer && changed.Master == h.Master &&
			changed.Info.Kind == h.Info.Kind && strings.EqualFold(changed.Address, h.Address) &&
			(mode == "primary" && changed.Name == m.RequestedName || mode == "alternative" && ownsName(changed, m.RequestedName)) {
			m.Interface, m.Status = changed.Name, "applied"
			return nil
		}
	}
	return fmt.Errorf("interface disappeared or name was not present after applying it; will retry")
}
