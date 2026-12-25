//go:build linux

package flow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	"veth-manager/internal/firewall"
)

func TestKernelFirewallSandoStateDirectory(t *testing.T) {
	path := os.Getenv("SANDO_SANDBOX_CONFIG")
	if path == "" {
		t.Skip("run tests/sando_sandbox_test.sh with a compiled flow test binary")
	}
	requireKernel(t)
	c, err := firewall.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, readOnly := range []string{path, c.ManualRules} {
		f, err := os.OpenFile(readOnly, os.O_WRONLY, 0)
		if err == nil {
			f.Close()
			t.Fatalf("administrator file is writable: %s", readOnly)
		}
		if !errors.Is(err, unix.EROFS) {
			t.Fatalf("expected read-only filesystem for %s: %v", readOnly, err)
		}
	}
	body := `[{"ignorelist_id":"sandbox","src_ip":"*","dst_ip":"*","dst_port":443,"protocol":17}]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	c.Enabled, c.SandoEndpoint = true, server.URL
	initial, err := firewall.LoadPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	m := configuredFirewallTestMeter(t, initial.Rules, c, 1, 0)
	s, _, _, _, _ := testService(t)
	s.options.firewall = initial
	s.interfaces[7].meter, s.interfaces[7].firewall = m, initial
	s.dropLog, err = os.Create(filepath.Join(t.TempDir(), "drops.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.dropLog.Close()
	verdict(t, m, "meter", ipv4Packet(false, 1234), 2)
	poller := firewall.SandoPoller{Config: c, Client: server.Client()}
	for _, port := range []uint16{443, 444} {
		body = fmt.Sprintf(`[{"ignorelist_id":"sandbox","src_ip":"*","dst_ip":"*","dst_port":%d,"protocol":17}]`, port)
		update, err := poller.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n, err := s.ReloadFirewall(update.Policy, update.Save); err != nil || n != 1 {
			t.Fatalf("persist and reload port %d: updated=%d error=%v", port, n, err)
		}
		saved, err := firewall.LoadPolicy(c)
		if err != nil || len(saved.Rules) != 1 || saved.Rules[0].DestinationPort != fmt.Sprint(port) {
			t.Fatalf("saved policy did not change to port %d: %+v %v", port, saved, err)
		}
		packet := ipv4Packet(false, 1234)
		binary.BigEndian.PutUint16(packet[36:38], port)
		verdict(t, m, "meter", packet, ^uint32(0))
		if port == 444 {
			verdict(t, m, "meter", ipv4Packet(false, 1234), 2)
		}
	}
}

func firewallTestMeter(t *testing.T, rules []firewall.Rule, icmp bool, rate, filter uint32) *kernelMeter {
	return configuredFirewallTestMeter(t, rules, firewall.Config{Enabled: true, PermitAllICMP: icmp}, rate, filter)
}

func configuredFirewallTestMeter(t *testing.T, rules []firewall.Rule, config firewall.Config, rate, filter uint32) *kernelMeter {
	t.Helper()
	requireKernel(t)
	compiled, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	p := &firewall.Policy{Config: config, Rules: rules, Kernel: compiled}
	m, err := loadConfiguredMeter(meterOptions{samplingRate: rate, filter: filter, firewall: p})
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			t.Fatalf("%+v", verifier)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	return m
}

func TestKernelFirewallQuietDeny(t *testing.T) {
	quiet, logged := false, true
	for _, config := range []firewall.Config{
		{Enabled: true, EnforcementDirection: "both"},
		{Enabled: true, AuditMode: true},
		{Enabled: true, EnforcementDirection: "egress"},
	} {
		t.Run(fmt.Sprintf("audit=%t-direction=%s", config.AuditMode, config.EnforcementDirection), func(t *testing.T) {
			rules := []firewall.Rule{
				{ID: "quiet", Direction: "both", Action: "deny", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443", Log: &quiet},
				{ID: "logged", Direction: "both", Action: "deny", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "444", Log: &logged},
			}
			m := configuredFirewallTestMeter(t, rules, config, 1, 0)
			for _, hook := range []struct {
				name      string
				direction uint8
			}{{"meter", 1}, {"meter_egress", 2}} {
				want := ^uint32(0)
				if config.Enforces(hook.direction) {
					want = 2
				}
				for _, port := range []uint16{443, 444, 445} {
					packet := ipv4Packet(false, 1234)
					binary.BigEndian.PutUint16(packet[36:38], port)
					verdict(t, m, hook.name, packet, want)
				}
			}
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 4 {
				t.Fatalf("quiet deny emitted events: %+v %v", drops, err)
			}
			for i, drop := range drops {
				if i%2 == 0 {
					if drop.Rule != 2 || drop.Reason != 1 {
						t.Fatalf("explicit logging changed: %+v", drop)
					}
				} else if drop.Rule != 0 || drop.Reason != 0 {
					t.Fatalf("default denial logging changed: %+v", drop)
				}
			}
			packets, err := m.Read()
			if err != nil || len(packets) != 6 {
				t.Fatalf("quiet denial affected IPFIX: %d %v", len(packets), err)
			}
			// Changing only logging must take effect on a policy replacement.
			rules[0].Log = nil
			compiled, err := firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.UpdateFirewall(&firewall.Policy{Config: config, Rules: rules, Kernel: compiled, Generation: 2}); err != nil {
				t.Fatal(err)
			}
			want := ^uint32(0)
			if config.Enforces(1) {
				want = 2
			}
			verdict(t, m, "meter", ipv4Packet(false, 1234), want)
			drops, err = m.ReadDrops()
			if err != nil || len(drops) != 1 || drops[0].Rule != 1 || drops[0].Generation != 2 {
				t.Fatalf("logging reload failed: %+v %v", drops, err)
			}
		})
	}
}

func TestKernelFirewallAuditVerdictsAndCapture(t *testing.T) {
	rules := []firewall.Rule{{ID: "deny", Direction: "ingress", Action: "deny", Source: "*", Destination: "*", Protocol: "udp"}}
	m := configuredFirewallTestMeter(t, rules, firewall.Config{Enabled: true, AuditMode: true}, 4, 0)
	for i := 0; i < 8; i++ {
		verdict(t, m, "meter", ipv4Packet(false, 1234), ^uint32(0))
	}
	verdict(t, m, "meter_egress", ipv4Packet(true, 1234), ^uint32(0))
	fragment := ipv4Packet(false, 1234)
	fragment[20] = 0x20
	verdict(t, m, "meter", fragment, ^uint32(0))
	bad := ipv4Packet(false, 1234)
	bad[14] = 0x40
	verdict(t, m, "meter", bad, ^uint32(0))
	unsupported := make([]byte, 14)
	verdict(t, m, "meter_egress", unsupported, ^uint32(0))
	packets, err := m.Read()
	if err != nil || len(packets) != 2 {
		t.Fatalf("audit IPFIX sampling: %d %v", len(packets), err)
	}
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 12 {
		t.Fatalf("audit events: %d %v", len(drops), err)
	}
	for i, drop := range drops {
		reason := uint8(1)
		switch i {
		case 8:
			reason = 0
		case 11:
			reason = 3
		case 10:
			reason = 2
		}
		if drop.Reason != reason {
			t.Fatalf("event %d: %+v", i, drop)
		}
	}
	disabled := configuredFirewallTestMeter(t, rules, firewall.Config{AuditMode: true}, 1, 0)
	verdict(t, disabled, "meter", ipv4Packet(false, 1234), ^uint32(0))
	if drops, err := disabled.ReadDrops(); err != nil || len(drops) != 0 {
		t.Fatalf("disabled firewall audited traffic: %+v %v", drops, err)
	}
}

func TestKernelFirewallAuditStateTracksOnlyPolicyAllows(t *testing.T) {
	rules := []firewall.Rule{{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"}}
	m := configuredFirewallTestMeter(t, rules, firewall.Config{Enabled: true, AuditMode: true, PermitAllICMP: true}, 1, 0)
	denied := ipv4Packet(false, 5678)
	binary.BigEndian.PutUint16(denied[36:38], 444)
	verdict(t, m, "meter", denied, ^uint32(0))
	reply := ipv4Packet(true, 5678)
	binary.BigEndian.PutUint16(reply[34:36], 444)
	verdict(t, m, "meter_egress", reply, ^uint32(0))
	verdict(t, m, "meter", ipv4Packet(false, 1234), ^uint32(0))
	verdict(t, m, "meter_egress", ipv4Packet(true, 1234), ^uint32(0))
	icmp := ipv4Packet(false, 1234)
	icmp[23] = 1
	verdict(t, m, "meter", icmp, ^uint32(0))
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 2 || drops[0].DestinationPort != 444 || drops[1].SourcePort != 444 {
		t.Fatalf("audit state: %+v %v", drops, err)
	}
}

func TestKernelFirewallAuditStateCapacityStillPermits(t *testing.T) {
	requireKernel(t)
	rules := []firewall.Rule{{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp"}}
	compiled, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, stateEntries: 1,
		firewall: &firewall.Policy{Config: firewall.Config{Enabled: true, AuditMode: true}, Rules: rules, Kernel: compiled}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	verdict(t, m, "meter", ipv4Packet(false, 1234), ^uint32(0))
	verdict(t, m, "meter", ipv4Packet(false, 5678), ^uint32(0))
	verdict(t, m, "meter_egress", ipv4Packet(true, 5678), ^uint32(0))
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 2 || drops[0].Reason != 4 || drops[1].Reason != 0 {
		t.Fatalf("audit full state table: %+v %v", drops, err)
	}
}

func verdict(t *testing.T, m *kernelMeter, program string, packet []byte, want uint32) {
	t.Helper()
	got, _, err := m.collection.Programs[program].Test(packet)
	if err != nil || got != want {
		t.Fatalf("%s verdict %d want %d: %v", program, got, want, err)
	}
}

func TestKernelFirewallDropTCPFlags(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%t", explicit), func(t *testing.T) {
			var rules []firewall.Rule
			if explicit {
				rules = []firewall.Rule{{ID: "deny", Direction: "both", Action: "deny",
					Source: "*", Destination: "*", Protocol: "*"}}
			}
			m := firewallTestMeter(t, rules, false, 1, 0)
			for _, hook := range []struct {
				name      string
				direction uint8
			}{{"meter", 1}, {"meter_egress", 2}} {
				for _, flags := range []uint8{0x00, 0x02, 0x12, 0x10, 0x18, 0x11, 0x04, 0xff} {
					packet := transportPacket(false, 6)
					packet[47] = flags
					verdict(t, m, hook.name, packet, 2)
					drops, err := m.ReadDrops()
					if err != nil || len(drops) != 1 {
						t.Fatalf("read TCP drop: %+v %v", drops, err)
					}
					drop := drops[0]
					if drop.TCPFlags != flags || drop.Protocol != 6 || drop.Direction != hook.direction {
						t.Fatalf("lost TCP drop metadata: %+v, want flags=%02x direction=%d", drop, flags, hook.direction)
					}
					if (explicit && (drop.Reason != 1 || drop.Rule != 1)) ||
						(!explicit && (drop.Reason != 0 || drop.Rule != 0)) {
						t.Fatalf("changed drop reason or rule: %+v", drop)
					}
				}
				verdict(t, m, hook.name, ipv4Packet(false, 1234), 2)
				drops, err := m.ReadDrops()
				if err != nil || len(drops) != 1 || drops[0].TCPFlags != 0 {
					t.Fatalf("TCP flags leaked into UDP drop: %+v %v", drops, err)
				}
			}
		})
	}
}

func TestKernelFirewallEnforcementDirection(t *testing.T) {
	rules := []firewall.Rule{{ID: "deny", Direction: "both", Action: "deny", Source: "*", Destination: "*", Protocol: "udp"}}
	for _, tc := range []struct {
		scope           string
		audit           bool
		ingress, egress uint32
	}{
		{"ingress", false, 2, ^uint32(0)},
		{"egress", false, ^uint32(0), 2},
		{"both", false, 2, 2},
		{"ingress", true, ^uint32(0), ^uint32(0)},
	} {
		t.Run(fmt.Sprintf("%s-audit-%t", tc.scope, tc.audit), func(t *testing.T) {
			m := configuredFirewallTestMeter(t, rules, firewall.Config{Enabled: true, EnforcementDirection: tc.scope, AuditMode: tc.audit}, 4, 0)
			for _, hook := range []struct {
				program string
				want    uint32
			}{{"meter", tc.ingress}, {"meter_egress", tc.egress}} {
				for i := 0; i < 4; i++ {
					verdict(t, m, hook.program, ipv4Packet(false, 1234), hook.want)
				}
				fragment := ipv4Packet(false, 1234)
				fragment[20] = 0x20
				verdict(t, m, hook.program, fragment, hook.want)
				malformed := ipv4Packet(false, 1234)
				malformed[14] = 0x40
				verdict(t, m, hook.program, malformed, hook.want)
			}
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 12 {
				t.Fatalf("both hooks must log denies: %d %v", len(drops), err)
			}
			packets, err := m.Read()
			// Samples 4 and 8 are UDP; sample 12 is malformed.
			if err != nil || len(packets) != 2 {
				t.Fatalf("IPFIX changed: %d %v", len(packets), err)
			}
		})
	}
}

func TestKernelFirewallDirectionalShadowState(t *testing.T) {
	rules := []firewall.Rule{{ID: "egress-allow", Direction: "egress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"}}
	m := configuredFirewallTestMeter(t, rules, firewall.Config{Enabled: true, EnforcementDirection: "ingress"}, 1, 0)
	verdict(t, m, "meter_egress", ipv4Packet(false, 1234), ^uint32(0))
	verdict(t, m, "meter", ipv4Packet(true, 1234), ^uint32(0))
	bypassed := ipv4Packet(false, 5678)
	binary.BigEndian.PutUint16(bypassed[36:38], 444)
	verdict(t, m, "meter_egress", bypassed, ^uint32(0))
	reply := ipv4Packet(true, 5678)
	binary.BigEndian.PutUint16(reply[34:36], 444)
	verdict(t, m, "meter", reply, 2)
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 2 || drops[0].Direction != 2 || drops[1].Direction != 1 {
		t.Fatalf("bypassed deny must not seed reply state: %+v %v", drops, err)
	}
}

func TestKernelFirewallCaptureBeforeDropAndSampling(t *testing.T) {
	m := firewallTestMeter(t, nil, true, 4, 0)
	for i := 0; i < 8; i++ {
		verdict(t, m, "meter", ipv4Packet(false, 1234), 2)
	}
	packets, err := m.Read()
	if err != nil || len(packets) != 2 {
		t.Fatalf("pre-drop capture: %d %v", len(packets), err)
	}
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 8 {
		t.Fatalf("unsampled drops: %d %v", len(drops), err)
	}
	for _, d := range drops {
		if d.SourcePort != 1234 || d.DestinationPort != 443 || d.Direction != 1 || d.Reason != 0 {
			t.Fatalf("drop: %+v", d)
		}
	}
	filtered := firewallTestMeter(t, nil, true, 1, 3)
	verdict(t, filtered, "meter", ipv4Packet(false, 1234), 2)
	if packets, err := filtered.Read(); err != nil || len(packets) != 0 {
		t.Fatalf("capture filter: %+v %v", packets, err)
	}
}

func TestKernelFirewallRingLossNeverBypassesPolicy(t *testing.T) {
	requireKernel(t)
	m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, ringBytes: 4096,
		firewall: &firewall.Policy{Config: firewall.Config{Enabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for i := 0; i < 128; i++ {
		verdict(t, m, "meter", ipv4Packet(false, 1234), 2)
	}
	losses, err := m.Losses()
	if err != nil || losses[0] == 0 {
		t.Fatalf("expected ring losses: %v %v", losses, err)
	}
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 128 {
		t.Fatalf("drops during meter overflow: %d %v", len(drops), err)
	}
}

func TestKernelFirewallLastRuleAtCapacity(t *testing.T) {
	rules := make([]firewall.Rule, firewall.MaxRulesPerVeth)
	for i := range rules {
		rules[i] = firewall.Rule{ID: fmt.Sprintf("rule-%d", i), Direction: "egress", Action: "allow",
			Source: "*", Destination: "*", Protocol: "udp", DestinationPort: fmt.Sprint(i)}
	}
	m := firewallTestMeter(t, rules, true, 1, 0)
	packet := ipv4Packet(false, 1234)
	binary.BigEndian.PutUint16(packet[36:38], 255)
	verdict(t, m, "meter_egress", packet, ^uint32(0))
	binary.BigEndian.PutUint16(packet[36:38], 256)
	verdict(t, m, "meter_egress", packet, 2)
	extra := rules[0]
	extra.ID = "extra"
	rules = append(rules, extra)
	compiled, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateFirewall(&firewall.Policy{Kernel: compiled}); err == nil {
		t.Fatal("installed policy beyond per-veth kernel capacity")
	}
}

func TestKernelFirewallVerificationComplexity(t *testing.T) {
	for _, rate := range []uint32{1, 100} {
		t.Run(fmt.Sprint(rate), func(t *testing.T) {
			started := time.Now()
			m := firewallTestMeter(t, nil, true, rate, 0)
			t.Logf("firewall load: %s", time.Since(started))
			for _, name := range []string{"meter", "meter_egress", "expire_states"} {
				info, err := m.collection.Programs[name].Info()
				if err != nil {
					t.Fatal(err)
				}
				if instructions, ok := info.VerifiedInstructions(); ok {
					t.Logf("%s: verified instructions=%d", name, instructions)
					if instructions > 100000 {
						t.Errorf("%s exceeds verifier complexity budget: %d > 100000", name, instructions)
					}
				}
			}
		})
	}
}

func TestKernelFirewallCIDRPrefixes(t *testing.T) {
	m := firewallTestMeter(t, nil, false, 1, 0)
	for _, addr := range []netip.Addr{
		netip.MustParseAddr("10.165.90.195"),
		netip.MustParseAddr("a123:4567:89ab:cdef:1234:5678:9abc:def1"),
	} {
		for _, source := range []bool{true, false} {
			for bits := 0; bits <= addr.BitLen(); bits++ {
				t.Run(fmt.Sprintf("%s/source=%t/%d", addr, source, bits), func(t *testing.T) {
					prefix := netip.PrefixFrom(addr, bits).Masked()
					rule := firewall.Rule{ID: "prefix", Direction: "both", Action: "allow",
						Source: "*", Destination: "*", Protocol: "tcp"}
					if source {
						rule.Source = prefix.String()
					} else {
						rule.Destination = prefix.String()
					}
					compiled, err := firewall.Compile([]firewall.Rule{rule})
					if err != nil {
						t.Fatal(err)
					}
					if err := m.UpdateFirewall(&firewall.Policy{Kernel: compiled}); err != nil {
						t.Fatal(err)
					}
					packet := transportPacket(false, 6)
					offset := 26
					if !addr.Is4() {
						packet = append(ipv6Packet(false), make([]byte, 12)...)
						binary.BigEndian.PutUint16(packet[18:20], 28)
						packet[54] = 6
						packet[74] = 0x50
						offset = 22
					}
					if !source {
						offset += len(addr.AsSlice())
					}
					check := func(candidate netip.Addr) {
						t.Helper()
						copy(packet[offset:], candidate.AsSlice())
						want := uint32(2)
						if prefix.Contains(candidate) {
							want = ^uint32(0)
						}
						verdict(t, m, "meter", packet, want)
						verdict(t, m, "meter_egress", packet, want)
					}
					check(addr)
					for _, bit := range []int{bits - 1, bits} {
						if bit < 0 || bit >= addr.BitLen() {
							continue
						}
						changed := addr.AsSlice()
						changed[bit/8] ^= 1 << (7 - bit%8)
						candidate, ok := netip.AddrFromSlice(changed)
						if !ok {
							t.Fatal("invalid test address")
						}
						check(candidate)
					}
				})
			}
		}
	}
}

func TestKernelFirewallRuleOrderDirectionAndSandoMatch(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "manual", Direction: "ingress", Action: "deny", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"},
		{ID: "sando:x", Direction: "both", Action: "allow", Source: "10.0.0.1", Destination: "10.0.0.2",
			Protocol: "udp", DestinationPort: "443", SandoMatch: true},
	}
	m := firewallTestMeter(t, rules, true, 1, 0)
	verdict(t, m, "meter", ipv4Packet(false, 1234), 2)
	verdict(t, m, "meter_egress", ipv4Packet(true, 1234), ^uint32(0))
	// Established replies run before manual denies.
	verdict(t, m, "meter", ipv4Packet(false, 1234), ^uint32(0))
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 1 || drops[0].Rule != 1 {
		t.Fatalf("manual precedence: %+v %v", drops, err)
	}
}

func TestKernelFirewallPartitionAndUpdatePreserveState(t *testing.T) {
	rules := make([]firewall.Rule, 600)
	for i := range rules {
		rules[i] = firewall.Rule{ID: fmt.Sprint(i), Direction: "both", Action: "allow",
			Source: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), Destination: "10.9.0.1",
			Protocol: "udp", SandoMatch: true}
	}
	kernel, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	p := &firewall.Policy{Config: firewall.Config{Enabled: true}, Rules: rules, Kernel: kernel}
	selected, err := p.ForEndpoint("10.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	requireKernel(t)
	m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, stateEntries: 1, firewall: selected})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	packet := ipv4Packet(false, 1234)
	copy(packet[30:34], []byte{10, 9, 0, 1})
	verdict(t, m, "meter", packet, ^uint32(0))
	copy(packet[26:30], []byte{10, 0, 2, 100})
	verdict(t, m, "meter", packet, 2)
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 1 || drops[0].Rule != 0 {
		t.Fatalf("other endpoint rule leaked: %+v %v", drops, err)
	}
	selected, err = p.ForEndpoint("10.0.2.100", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateFirewall(selected); err != nil {
		t.Fatal(err)
	}
	verdict(t, m, "meter", packet, 2)
	drops, err = m.ReadDrops()
	if err != nil || len(drops) != 1 || drops[0].Rule != 600 || drops[0].Reason != 4 {
		t.Fatalf("stable global log ID and retained state: %+v %v", drops, err)
	}
	reply := ipv4Packet(true, 1234)
	copy(reply[26:30], []byte{10, 9, 0, 1})
	verdict(t, m, "meter_egress", reply, ^uint32(0))
	copy(packet[26:30], []byte{10, 0, 0, 1})
	binary.BigEndian.PutUint16(packet[34:36], 5678)
	verdict(t, m, "meter", packet, 2)
}

func TestKernelFirewallICMPAndFragments(t *testing.T) {
	m := firewallTestMeter(t, nil, true, 1, 0)
	icmp := ipv4Packet(false, 1234)
	icmp[23] = 1
	verdict(t, m, "meter", icmp, ^uint32(0))
	icmp6 := ipv6Packet(false)
	icmp6[54] = 58
	verdict(t, m, "meter_egress", icmp6, ^uint32(0))
	disabled := firewallTestMeter(t, nil, false, 1, 0)
	verdict(t, disabled, "meter", icmp, 2)
	fragment := ipv4Packet(false, 1234)
	fragment[20] = 0x20
	verdict(t, m, "meter", fragment, 2)
	fragment[23] = 1
	verdict(t, m, "meter", fragment, ^uint32(0))
	fragment[20], fragment[21] = 0, 1
	verdict(t, m, "meter", fragment, ^uint32(0))
	verdict(t, disabled, "meter", fragment, 2)
}

type kernelFragmentKey struct {
	Source, Destination                  [16]byte
	ID                                   uint32
	Protocol, Family, Direction, Padding uint8
}

type kernelFragmentValue struct {
	Lock, Generation            uint32
	First                       uint64
	SourcePort, DestinationPort uint16
	Protocol, Retiring          uint8
	Padding                     [2]byte
}

func fragmentPackets(family uint8, id uint32) (first, later []byte) {
	first = ipv4Packet(false, 1234)
	if family == 6 {
		first = ipv6Packet(false)
		first[20] = 44
		binary.BigEndian.PutUint16(first[56:58], 1)
		binary.BigEndian.PutUint32(first[58:62], id)
		binary.BigEndian.PutUint16(first[66:68], 16)
	} else {
		binary.BigEndian.PutUint16(first[18:20], uint16(id))
		binary.BigEndian.PutUint16(first[20:22], 0x2000)
		binary.BigEndian.PutUint16(first[38:40], 16)
	}
	later = append([]byte(nil), first...)
	if family == 6 {
		binary.BigEndian.PutUint16(later[56:58], 8)
		clear(later[62:])
	} else {
		binary.BigEndian.PutUint16(later[20:22], 1)
		clear(later[34:])
	}
	return first, later
}

func TestKernelFirewallFragmentTracking(t *testing.T) {
	for _, family := range []uint8{4, 6} {
		t.Run(fmt.Sprint(family), func(t *testing.T) {
			rules := []firewall.Rule{
				{ID: "deny", Direction: "both", Action: "deny", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "444"},
				{ID: "allow", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"},
			}
			// Neither sampling nor a TCP-only capture filter may bypass fragment policy.
			m := firewallTestMeter(t, rules, true, 4, 3)
			first, later := fragmentPackets(family, 123)
			verdict(t, m, "meter", later, 2)
			verdict(t, m, "meter", first, ^uint32(0))
			verdict(t, m, "meter", later, ^uint32(0))
			verdict(t, m, "meter_egress", later, 2)
			for _, change := range []string{"id", "source", "destination", "protocol"} {
				other := append([]byte(nil), later...)
				switch change {
				case "id":
					if family == 6 {
						other[61]++
					} else {
						other[19]++
					}
				case "source":
					if family == 6 {
						other[37]++
					} else {
						other[29]++
					}
				case "destination":
					if family == 6 {
						other[53]++
					} else {
						other[33]++
					}
				case "protocol":
					if family == 6 {
						other[54] = 6
					} else {
						other[23] = 6
					}
				}
				verdict(t, m, "meter", other, 2)
			}
			// A denied new datagram reusing an ID invalidates its old authorization.
			portOffset := 34
			if family == 6 {
				portOffset = 62
			}
			binary.BigEndian.PutUint16(first[portOffset:portOffset+2], 5678)
			binary.BigEndian.PutUint16(first[portOffset+2:portOffset+4], 444)
			verdict(t, m, "meter", first, 2)
			verdict(t, m, "meter", later, 2)
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 8 {
				t.Fatalf("fragment drops: %+v %v", drops, err)
			}
			for i, drop := range drops {
				want := uint8(3)
				if i == 6 {
					want = 1
					if drop.DestinationPort != 444 || drop.Rule != 1 {
						t.Fatalf("first fragment did not match its port rule: %+v", drop)
					}
				}
				if drop.Reason != want {
					t.Fatalf("fragment drop %d: %+v", i, drop)
				}
			}
			packets, err := m.Read()
			if err != nil || len(packets) != 0 {
				t.Fatalf("fragments leaked into IPFIX: %d %v", len(packets), err)
			}
		})
	}
}

func TestKernelFirewallFragmentExpiryAndReload(t *testing.T) {
	for _, family := range []uint8{4, 6} {
		t.Run(fmt.Sprint(family), func(t *testing.T) {
			rules := []firewall.Rule{{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"}}
			m := firewallTestMeter(t, rules, true, 1, 0)
			first, later := fragmentPackets(family, 123)
			verdict(t, m, "meter", first, ^uint32(0))
			key := kernelFragmentKey{ID: 123, Family: family, Protocol: 17, Direction: 1}
			if family == 6 {
				copy(key.Source[:], first[22:38])
				copy(key.Destination[:], first[38:54])
			} else {
				copy(key.Source[:], first[26:30])
				copy(key.Destination[:], first[30:34])
			}
			var saved kernelFragmentValue
			if err := m.collection.Maps["fragments"].Lookup(key, &saved); err != nil {
				t.Fatal(err)
			}
			verdict(t, m, "meter", later, ^uint32(0))
			var refreshed kernelFragmentValue
			if err := m.collection.Maps["fragments"].Lookup(key, &refreshed); err != nil {
				t.Fatal(err)
			}
			if saved.First != refreshed.First {
				t.Fatal("later fragments extended authorization lifetime")
			}
			now, err := monotonic()
			if err != nil {
				t.Fatal(err)
			}
			saved.First = now - uint64(31*time.Second)
			if err := m.collection.Maps["fragments"].Update(key, saved, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			verdict(t, m, "meter", later, 2)
			verdict(t, m, "expire_states", make([]byte, 14), 0)
			if err := m.collection.Maps["fragments"].Lookup(key, &saved); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatalf("expired fragment was not reclaimed: %v", err)
			}
			verdict(t, m, "meter", first, ^uint32(0))
			if err := m.UpdateFirewall(&firewall.Policy{Generation: 2}); err != nil {
				t.Fatal(err)
			}
			verdict(t, m, "meter", later, 2)
			verdict(t, m, "meter", first, 2)
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 3 || drops[0].Reason != 3 ||
				drops[1].Reason != 3 || drops[1].Generation != 2 || drops[2].Reason != 0 {
				t.Fatalf("fragment expiry/reload: %+v %v", drops, err)
			}
		})
	}
}

func TestKernelFirewallFragmentAuditAndCapacity(t *testing.T) {
	for _, audit := range []bool{false, true} {
		t.Run(fmt.Sprint(audit), func(t *testing.T) {
			requireKernel(t)
			rules := []firewall.Rule{{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"}}
			compiled, err := firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, fragmentEntries: 1,
				firewall: &firewall.Policy{Config: firewall.Config{Enabled: true, AuditMode: audit}, Kernel: compiled}})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			want := uint32(2)
			if audit {
				want = ^uint32(0)
			}
			first, later := fragmentPackets(4, 1)
			binary.BigEndian.PutUint16(first[36:38], 444)
			verdict(t, m, "meter", first, want)
			verdict(t, m, "meter", later, want)
			first, later = fragmentPackets(4, 2)
			verdict(t, m, "meter", first, ^uint32(0))
			verdict(t, m, "meter", later, ^uint32(0))
			first, later = fragmentPackets(4, 3)
			verdict(t, m, "meter", first, want)
			verdict(t, m, "meter", later, want)
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 4 || drops[0].Reason != 0 ||
				drops[1].Reason != 3 || drops[2].Reason != 4 || drops[3].Reason != 3 {
				t.Fatalf("fragment audit/capacity: %+v %v", drops, err)
			}
		})
	}
}

func TestKernelFirewallFragmentTransportHeaders(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"},
		{ID: "tcp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "tcp", DestinationPort: "443"},
	}
	m := firewallTestMeter(t, rules, false, 1, 0)
	first, later := fragmentPackets(4, 1)
	first = append(first, make([]byte, 16)...)
	binary.BigEndian.PutUint16(first[16:18], 44)
	first[23] = 6
	clear(first[38:])
	first[46], first[47] = 0x50, 2
	later[23] = 6
	binary.BigEndian.PutUint16(later[20:22], 3)
	verdict(t, m, "meter", first, ^uint32(0))
	verdict(t, m, "meter", later, ^uint32(0))

	// A fragmented UDP response can use connection state from an allowed request.
	first, later = fragmentPackets(4, 2)
	verdict(t, m, "meter", first, ^uint32(0))
	first, later = fragmentPackets(4, 3)
	for _, packet := range [][]byte{first, later} {
		copy(packet[26:30], []byte{10, 0, 0, 2})
		copy(packet[30:34], []byte{10, 0, 0, 1})
	}
	binary.BigEndian.PutUint16(first[34:36], 443)
	binary.BigEndian.PutUint16(first[36:38], 1234)
	verdict(t, m, "meter_egress", first, ^uint32(0))
	verdict(t, m, "meter_egress", later, ^uint32(0))

	first, later = fragmentPackets(6, 4)
	// Destination Options after the fragment header belong only to the first fragment.
	first = append(append(append([]byte(nil), first[:62]...), make([]byte, 8)...), first[62:]...)
	binary.BigEndian.PutUint16(first[18:20], 24)
	first[54], first[62] = 60, 17
	later[54] = 60
	binary.BigEndian.PutUint16(later[56:58], 16)
	verdict(t, m, "meter", first, ^uint32(0))
	verdict(t, m, "meter", later, ^uint32(0))

	first, later = fragmentPackets(6, 5)
	binary.BigEndian.PutUint16(first[56:58], 0)
	binary.BigEndian.PutUint16(first[66:68], 8)
	verdict(t, m, "meter", first, ^uint32(0))
	verdict(t, m, "meter", later, 2)
	// Malformed first fragments must not authorize subsequent fragments.
	first, later = fragmentPackets(4, 6)
	first[14] = 0x40
	verdict(t, m, "meter", first, 2)
	verdict(t, m, "meter", later, 2)
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 3 || drops[0].Reason != 3 ||
		drops[1].Reason != 2 || drops[2].Reason != 3 {
		t.Fatalf("fragment transport handling: %+v %v", drops, err)
	}
}

func TestKernelFirewallConcurrentRuleReplacement(t *testing.T) {
	rules := []firewall.Rule{
		{ID: "first", Direction: "both", Action: "deny", Source: "*", Destination: "*", Protocol: "udp"},
		{ID: "second", Direction: "both", Action: "allow", Source: "*", Destination: "*", Protocol: "udp"},
	}
	m := firewallTestMeter(t, rules, true, 1, 0)
	first, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	rules[0].Source = "10.99.0.1"
	rules[1].Action = "deny"
	second, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 400; i++ {
			got, _, err := m.collection.Programs["meter"].Test(ipv4Packet(false, 1234))
			if err != nil || got != 2 {
				done <- fmt.Errorf("partial policy permitted packet: verdict=%d error=%v", got, err)
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 50; i++ {
		kernel := first
		if i%2 == 0 {
			kernel = second
		}
		if err = m.UpdateFirewall(&firewall.Policy{Kernel: kernel}); err != nil {
			break
		}
	}
	packetErr := <-done
	if err != nil || packetErr != nil {
		t.Fatalf("atomic replacement: update=%v packets=%v", err, packetErr)
	}
}

func TestKernelFirewallReloadRevokesOnlyChangedVethState(t *testing.T) {
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			rules := []firewall.Rule{{ID: "allow", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: protocol}}
			changed := firewallTestMeter(t, rules, true, 1, 0)
			unchanged := firewallTestMeter(t, rules, true, 1, 0)
			forward, reply := ipv4Packet(false, 1234), ipv4Packet(true, 1234)
			if protocol == "tcp" {
				forward, reply = transportPacket(false, 6), transportPacket(true, 6)
			}
			for _, m := range []*kernelMeter{changed, unchanged} {
				if protocol == "tcp" {
					forward[47], reply[47] = 2, 0x12
					verdict(t, m, "meter", forward, ^uint32(0))
					verdict(t, m, "meter_egress", reply, ^uint32(0))
					forward[47], reply[47] = 0x10, 0x10
				}
				verdict(t, m, "meter", forward, ^uint32(0))
				verdict(t, m, "meter_egress", reply, ^uint32(0))
			}
			if err := changed.UpdateFirewall(&firewall.Policy{Generation: 2}); err != nil {
				t.Fatal(err)
			}
			verdict(t, changed, "meter", forward, 2)
			verdict(t, changed, "meter_egress", reply, 2)
			verdict(t, unchanged, "meter_egress", reply, ^uint32(0))
			drops, err := changed.ReadDrops()
			if err != nil || len(drops) != 2 || drops[0].Generation != 2 {
				t.Fatalf("reload events: %+v %v", drops, err)
			}
			// Restoring the allow must create state in the new generation.
			kernel, err := firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := changed.UpdateFirewall(&firewall.Policy{Generation: 3, Kernel: kernel}); err != nil {
				t.Fatal(err)
			}
			if protocol == "tcp" {
				forward[47], reply[47] = 2, 0x12
			}
			verdict(t, changed, "meter", forward, ^uint32(0))
			verdict(t, changed, "meter_egress", reply, ^uint32(0))
		})
	}
}

type kernelConnectionValue struct {
	Lock, Stage         uint32
	Last                uint64
	Generation, Padding uint32
}

func TestKernelFirewallStatelessManagement(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		t.Run(protocol, func(t *testing.T) {
			rules := []firewall.Rule{
				{ID: "management", Direction: "ingress", Action: "allow", Source: "10.0.0.1", Destination: "10.0.0.2", Protocol: protocol, DestinationPort: "443", Stateless: true},
				{ID: "tracked", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "444"},
			}
			kernel, err := firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			requireKernel(t)
			m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, stateEntries: 1,
				firewall: &firewall.Policy{Config: firewall.Config{Enabled: true}, Rules: rules, Kernel: kernel}})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			tracked := ipv4Packet(false, 5678)
			binary.BigEndian.PutUint16(tracked[36:38], 444)
			verdict(t, m, "meter", tracked, ^uint32(0))
			forward, reply := ipv4Packet(false, 1234), ipv4Packet(true, 1234)
			if protocol == "tcp" {
				forward, reply = transportPacket(false, 6), transportPacket(true, 6)
				forward[47], reply[47] = 0x18, 0x18
			}
			// A full state table and a missing TCP handshake must not block management traffic.
			verdict(t, m, "meter", forward, ^uint32(0))
			verdict(t, m, "meter_egress", reply, 2)
			key := Key{Family: 4, Protocol: forward[23], SourcePort: 1234, DestinationPort: 443, Padding: 1}
			copy(key.Source[:], forward[26:30])
			copy(key.Destination[:], forward[30:34])
			var state kernelConnectionValue
			if err := m.collection.Maps["connections"].Lookup(key, &state); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatalf("stateless rule created connection state: %+v %v", state, err)
			}
			rules = append(rules, firewall.Rule{ID: "management-reply", Direction: "egress", Action: "allow",
				Source: "10.0.0.2", Destination: "10.0.0.1", Protocol: protocol, SourcePort: "443", Stateless: true})
			kernel, err = firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.UpdateFirewall(&firewall.Policy{Generation: 2, Kernel: kernel}); err != nil {
				t.Fatal(err)
			}
			verdict(t, m, "meter_egress", reply, ^uint32(0))
			verdict(t, m, "meter", forward, ^uint32(0))
			bad := append([]byte(nil), forward...)
			bad[29] = 3
			verdict(t, m, "meter", bad, 2)
			verdict(t, m, "meter", forward[:len(forward)-1], 2)
			rules = append([]firewall.Rule{{ID: "deny-management", Direction: "ingress", Action: "deny",
				Source: "*", Destination: "*", Protocol: protocol, DestinationPort: "443"}}, rules...)
			kernel, err = firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.UpdateFirewall(&firewall.Policy{Generation: 3, Kernel: kernel}); err != nil {
				t.Fatal(err)
			}
			verdict(t, m, "meter", forward, 2)
		})
	}
}

func TestKernelFirewallStatelessFragments(t *testing.T) {
	m := firewallTestMeter(t, []firewall.Rule{{ID: "management", Direction: "ingress", Action: "allow",
		Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443", Stateless: true}}, false, 1, 0)
	first, later := fragmentPackets(4, 123)
	verdict(t, m, "meter", later, 2)
	verdict(t, m, "meter", first, ^uint32(0))
	verdict(t, m, "meter", later, ^uint32(0))
	verdict(t, m, "meter_egress", later, 2)
}

func TestKernelFirewallReloadRevalidatesIndividualFlows(t *testing.T) {
	for _, protocol := range []string{"tcp", "udp"} {
		for _, cleanup := range []bool{false, true} {
			for _, change := range []string{"unrelated-addition", "remove", "narrow", "earlier-deny", "fallback", "stateless", "direction"} {
				t.Run(fmt.Sprintf("%s/cleanup=%t/%s", protocol, cleanup, change), func(t *testing.T) {
					rules := []firewall.Rule{
						{ID: "keep", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: protocol, SourcePort: "1234", DestinationPort: "443"},
						{ID: "change", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: protocol, SourcePort: "5678", DestinationPort: "443"},
					}
					m := firewallTestMeter(t, rules, false, 1, 0)
					keys := make([]Key, 2)
					saved := make([]kernelConnectionValue, 2)
					replies := make([][]byte, 2)
					for i, port := range []uint16{1234, 5678} {
						forward, reply := ipv4Packet(false, port), ipv4Packet(true, port)
						if protocol == "tcp" {
							forward, reply = transportPacket(false, 6), transportPacket(true, 6)
							binary.BigEndian.PutUint16(forward[34:36], port)
							binary.BigEndian.PutUint16(reply[36:38], port)
							forward[47], reply[47] = 2, 0x12
							verdict(t, m, "meter", forward, ^uint32(0))
							verdict(t, m, "meter_egress", reply, ^uint32(0))
							forward[47], reply[47] = 0x10, 0x18
						}
						verdict(t, m, "meter", forward, ^uint32(0))
						verdict(t, m, "meter_egress", reply, ^uint32(0))
						keys[i] = Key{Family: 4, Protocol: forward[23], SourcePort: port, DestinationPort: 443, Padding: 1}
						copy(keys[i].Source[:], forward[26:30])
						copy(keys[i].Destination[:], forward[30:34])
						if err := m.collection.Maps["connections"].Lookup(keys[i], &saved[i]); err != nil {
							t.Fatal(err)
						}
						replies[i] = reply
					}
					keepChanged := change == "unrelated-addition" || change == "fallback"
					switch change {
					case "unrelated-addition":
						rules = append(rules, firewall.Rule{ID: "unrelated", Direction: "both", Action: "allow", Source: "*", Destination: "*", Protocol: protocol, DestinationPort: "444"})
					case "remove", "fallback":
						rules = rules[:1]
						if change == "fallback" {
							rules = append(rules, firewall.Rule{ID: "replacement", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: protocol})
						}
					case "narrow":
						rules[1].DestinationPort = "444"
					case "earlier-deny":
						rules = append([]firewall.Rule{{ID: "deny", Direction: "ingress", Action: "deny", Source: "*", Destination: "*", Protocol: protocol, SourcePort: "5678"}}, rules...)
					case "stateless":
						rules[1].Stateless = true
					case "direction":
						rules[1].Direction = "egress"
					}
					kernel, err := firewall.Compile(rules)
					if err != nil {
						t.Fatal(err)
					}
					if err := m.UpdateFirewall(&firewall.Policy{Generation: 2, Kernel: kernel}); err != nil {
						t.Fatal(err)
					}
					if cleanup {
						verdict(t, m, "expire_states", make([]byte, 14), 0)
						var after kernelConnectionValue
						if err := m.collection.Maps["connections"].Lookup(keys[0], &after); err != nil ||
							after.Generation != 2 || after.Stage != saved[0].Stage || after.Last != saved[0].Last {
							t.Fatalf("cleanup reset permitted connection: %+v %v", after, err)
						}
					}
					verdict(t, m, "meter_egress", replies[0], ^uint32(0))
					want := uint32(2)
					if keepChanged {
						want = ^uint32(0)
					}
					verdict(t, m, "meter_egress", replies[1], want)
					drops, err := m.ReadDrops()
					if err != nil {
						t.Fatal(err)
					}
					if keepChanged {
						if len(drops) != 0 {
							t.Fatalf("permitted connection dropped: %+v", drops)
						}
					} else {
						reason := uint8(3)
						if cleanup {
							reason = 1
						}
						if len(drops) != 1 || drops[0].Reason != 0 || drops[0].StateReason != reason {
							t.Fatalf("missing revocation diagnostic: %+v", drops)
						}
					}
				})
			}
		}
	}
}

func TestKernelFirewallStateMissDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stage  uint32
		reason uint8
	}{
		{"no-state", 0, 1}, {"expired", 3, 2}, {"handshake", 1, 4},
		{"inactive", 0, 5}, {"retiring", 5, 6}, {"newer-generation", 3, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := firewallTestMeter(t, []firewall.Rule{{ID: "tcp", Direction: "ingress", Action: "allow",
				Source: "*", Destination: "*", Protocol: "tcp", DestinationPort: "443"}}, false, 1, 0)
			key := Key{Family: 4, Protocol: 6, SourcePort: 1234, DestinationPort: 443, Padding: 1}
			copy(key.Source[:], []byte{10, 0, 0, 1})
			copy(key.Destination[:], []byte{10, 0, 0, 2})
			if tc.name != "no-state" {
				now, err := monotonic()
				if err != nil {
					t.Fatal(err)
				}
				state := kernelConnectionValue{Stage: tc.stage, Last: now, Generation: 1}
				if tc.name == "expired" {
					state.Last -= uint64(301 * time.Second)
					state.Generation = 0
				}
				if tc.name == "newer-generation" {
					state.Generation = 2
				}
				if err := m.collection.Maps["connections"].Update(key, state, ebpf.UpdateAny); err != nil {
					t.Fatal(err)
				}
			}
			reply := transportPacket(true, 6)
			reply[47] = 0x18
			verdict(t, m, "meter_egress", reply, 2)
			drops, err := m.ReadDrops()
			if err != nil || len(drops) != 1 || drops[0].StateReason != tc.reason {
				t.Fatalf("state miss diagnostic: %+v %v", drops, err)
			}
		})
	}
}

func TestKernelFirewallReloadPreservesIPv6SandoState(t *testing.T) {
	for _, direction := range []struct {
		forward, reverse string
		hook             uint8
	}{{"meter", "meter_egress", 1}, {"meter_egress", "meter", 2}} {
		t.Run(direction.forward, func(t *testing.T) {
			rules := []firewall.Rule{{ID: "sando:keep", Direction: "both", Action: "allow",
				Source: "2001:db8::1", Destination: "2001:db8::2", Protocol: "udp", DestinationPort: "443", SandoMatch: true}}
			m := firewallTestMeter(t, rules, false, 1, 0)
			forward, reply := ipv6Packet(false), ipv6Packet(true)
			verdict(t, m, direction.forward, forward, ^uint32(0))
			verdict(t, m, direction.reverse, reply, ^uint32(0))
			key := Key{Family: 6, Protocol: 17, SourcePort: 1234, DestinationPort: 443, Padding: direction.hook}
			copy(key.Source[:], forward[22:38])
			copy(key.Destination[:], forward[38:54])
			var before kernelConnectionValue
			if err := m.collection.Maps["connections"].Lookup(key, &before); err != nil {
				t.Fatal(err)
			}
			rules = append([]firewall.Rule{{ID: "sando:unrelated", Direction: "both", Action: "allow",
				Source: "2001:db8::3", Destination: "*", Protocol: "udp", SandoMatch: true}}, rules...)
			kernel, err := firewall.Compile(rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.UpdateFirewall(&firewall.Policy{Generation: 2, Kernel: kernel}); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				for i := 0; i < 100; i++ {
					got, _, err := m.collection.Programs[direction.reverse].Test(reply)
					if err != nil || got != ^uint32(0) {
						done <- fmt.Errorf("reply during cleanup: verdict=%d error=%v", got, err)
						return
					}
				}
				done <- nil
			}()
			var cleanupErr error
			for i := 0; i < 25; i++ {
				if _, _, err := m.collection.Programs["expire_states"].Test(make([]byte, 14)); err != nil {
					cleanupErr = err
					break
				}
			}
			packetErr := <-done
			if cleanupErr != nil || packetErr != nil {
				t.Fatalf("concurrent revalidation: cleanup=%v packets=%v", cleanupErr, packetErr)
			}
			var after kernelConnectionValue
			if err := m.collection.Maps["connections"].Lookup(key, &after); err != nil ||
				after.Generation != 2 || after.Stage != before.Stage || after.Last < before.Last {
				t.Fatalf("valid IPv6 Sando state lost: %+v %v", after, err)
			}
		})
	}
}

func TestKernelFirewallTCPHandshakeAndExpiry(t *testing.T) {
	r := firewall.Rule{ID: "tcp", Direction: "ingress", Action: "allow", Source: "10.0.0.0/24", Destination: "*", Protocol: "tcp", DestinationPort: "443"}
	m := firewallTestMeter(t, []firewall.Rule{r}, true, 1, 0)
	syn := transportPacket(false, 6)
	syn[47] = 2
	reply := transportPacket(true, 6)
	reply[47] = 0x10
	verdict(t, m, "meter_egress", reply, 2)
	verdict(t, m, "meter", syn, ^uint32(0))
	verdict(t, m, "meter_egress", reply, 2)
	reply[47] = 0x13
	verdict(t, m, "meter_egress", reply, 2)
	reply[47] = 0x12
	verdict(t, m, "meter_egress", reply, ^uint32(0))
	ack := transportPacket(false, 6)
	ack[47] = 0x10
	verdict(t, m, "meter", ack, ^uint32(0))
	reply[47] = 0x10
	verdict(t, m, "meter_egress", reply, ^uint32(0))
	key := Key{Family: 4, Protocol: 6, SourcePort: 1234, DestinationPort: 443, Padding: 1}
	copy(key.Source[:], []byte{10, 0, 0, 1})
	copy(key.Destination[:], []byte{10, 0, 0, 2})
	now, err := monotonic()
	if err != nil {
		t.Fatal(err)
	}
	old := struct {
		Lock, Stage         uint32
		Last                uint64
		Generation, Padding uint32
	}{Stage: 3, Last: now - 301000000000, Generation: 1}
	if err := m.collection.Maps["connections"].Update(key, old, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	verdict(t, m, "expire_states", make([]byte, 14), 0)
	verdict(t, m, "meter_egress", reply, 2)
	binary.BigEndian.PutUint16(syn[36:38], 0)
	verdict(t, m, "meter", syn, 2)
}

func TestKernelFirewallStateCapacityAndUDPExpiry(t *testing.T) {
	requireKernel(t)
	rules := []firewall.Rule{{ID: "udp", Direction: "ingress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp"}}
	compiled, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadConfiguredMeter(meterOptions{samplingRate: 1, stateEntries: 1,
		firewall: &firewall.Policy{Config: firewall.Config{Enabled: true}, Rules: rules, Kernel: compiled}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	verdict(t, m, "meter", ipv4Packet(false, 1234), ^uint32(0))
	verdict(t, m, "meter", ipv4Packet(false, 5678), 2)
	verdict(t, m, "meter_egress", ipv4Packet(true, 1234), ^uint32(0))
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 1 || drops[0].Reason != 4 {
		t.Fatalf("state capacity: %+v %v", drops, err)
	}
	key := Key{Family: 4, Protocol: 17, SourcePort: 1234, DestinationPort: 443, Padding: 1}
	copy(key.Source[:], []byte{10, 0, 0, 1})
	copy(key.Destination[:], []byte{10, 0, 0, 2})
	now, err := monotonic()
	if err != nil {
		t.Fatal(err)
	}
	old := struct {
		Lock, Stage         uint32
		Last                uint64
		Generation, Padding uint32
	}{Stage: 1, Last: now - 31000000000, Generation: 1}
	if err := m.collection.Maps["connections"].Update(key, old, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	verdict(t, m, "meter_egress", ipv4Packet(true, 1234), 2)
	verdict(t, m, "expire_states", make([]byte, 14), 0)
	verdict(t, m, "meter", ipv4Packet(false, 5678), ^uint32(0))
	verdict(t, m, "meter_egress", ipv4Packet(true, 5678), ^uint32(0))
}

func TestKernelFirewallLiveTCXDrop(t *testing.T) {
	testKernelFirewallLiveTCX(t, false)
}

func TestKernelFirewallAuditLiveTCX(t *testing.T) {
	testKernelFirewallLiveTCX(t, true)
}

func testKernelFirewallLiveTCX(t *testing.T, audit bool) {
	requireKernel(t)
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s %v", args, out, err)
		}
	}
	ip("link", "add", "fwhost", "type", "veth", "peer", "name", "fwpeer")
	defer exec.Command("ip", "link", "del", "fwhost").Run()
	for _, name := range []string{"fwhost", "fwpeer"} {
		ip("link", "set", name, "addrgenmode", "none")
		ip("link", "set", name, "up")
	}
	host, err := net.InterfaceByName("fwhost")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.InterfaceByName("fwpeer")
	if err != nil {
		t.Fatal(err)
	}
	rules := []firewall.Rule{{ID: "udp", Direction: "egress", Action: "allow", Source: "*", Destination: "*", Protocol: "udp", DestinationPort: "443"}}
	compiled, err := firewall.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	attached, err := attachMeter(Interface{Index: host.Index, Name: host.Name}, meterOptions{samplingRate: 1,
		firewall: &firewall.Policy{Config: firewall.Config{Enabled: true, AuditMode: audit}, Rules: rules, Kernel: compiled}})
	if err != nil {
		t.Fatal(err)
	}
	defer attached.Close()
	m := attached.(*kernelMeter)
	tx, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(0x0800)))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(tx)
	rx, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(0x0800)))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(rx)
	if err := unix.Bind(rx, &unix.SockaddrLinklayer{Ifindex: peer.Index, Protocol: htons(0x0800)}); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetsockoptTimeval(rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000}); err != nil {
		t.Fatal(err)
	}
	packet := ipv4Packet(false, 1234)
	copy(packet[:6], peer.HardwareAddr)
	copy(packet[6:12], host.HardwareAddr)
	send := func(port uint16) error {
		t.Helper()
		binary.BigEndian.PutUint16(packet[36:38], port)
		return unix.Sendto(tx, packet, 0, &unix.SockaddrLinklayer{Ifindex: host.Index, Protocol: htons(0x0800)})
	}
	if err := send(444); err != nil && (audit || !errors.Is(err, unix.ENOBUFS)) {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	n, _, recvErr := unix.Recvfrom(rx, buffer, 0)
	if audit {
		if recvErr != nil || n != len(packet) {
			t.Fatalf("audit packet not delivered: n=%d err=%v", n, recvErr)
		}
	} else if n > 0 || (!errors.Is(recvErr, unix.EAGAIN) && !errors.Is(recvErr, unix.EWOULDBLOCK)) {
		t.Fatalf("denied packet reached peer: n=%d err=%v", n, recvErr)
	}
	if err := send(443); err != nil {
		t.Fatal(err)
	}
	if n, _, err := unix.Recvfrom(rx, buffer, 0); err != nil || n != len(packet) {
		t.Fatalf("allowed packet not delivered: %d %v", n, err)
	}
	time.Sleep(10 * time.Millisecond)
	packets, err := m.Read()
	if err != nil || len(packets) != 2 {
		t.Fatalf("live pre-verdict capture: %d %v", len(packets), err)
	}
	drops, err := m.ReadDrops()
	if err != nil || len(drops) != 1 || drops[0].Direction != 2 || drops[0].DestinationPort != 444 {
		t.Fatalf("live egress drop: %+v %v", drops, err)
	}
	first, later := fragmentPackets(4, 123)
	for _, fragment := range [][]byte{first, later} {
		copy(fragment[:6], peer.HardwareAddr)
		copy(fragment[6:12], host.HardwareAddr)
		if err := unix.Sendto(tx, fragment, 0, &unix.SockaddrLinklayer{Ifindex: host.Index, Protocol: htons(0x0800)}); err != nil {
			t.Fatal(err)
		}
		if n, _, err := unix.Recvfrom(rx, buffer, 0); err != nil || n != len(fragment) {
			t.Fatalf("allowed fragment not delivered: %d %v", n, err)
		}
	}
}
