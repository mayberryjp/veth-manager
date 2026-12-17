//go:build linux

package flow

import (
	"testing"

	"github.com/cilium/ebpf"

	"veth-manager/internal/firewall"
)

func TestKernelFirewallEstablishedSYNACKRetransmission(t *testing.T) {
	for _, direction := range []struct {
		name, forward, reverse string
		hook                   uint8
	}{
		{"ingress", "meter", "meter_egress", 1},
		{"egress", "meter_egress", "meter", 2},
	} {
		t.Run(direction.name, func(t *testing.T) {
			rule := firewall.Rule{ID: "tcp", Direction: direction.name, Action: "allow",
				Source: "*", Destination: "*", Protocol: "tcp", DestinationPort: "443"}
			m := firewallTestMeter(t, []firewall.Rule{rule}, true, 1, 0)
			syn, synack, ack := transportPacket(false, 6), transportPacket(true, 6), transportPacket(false, 6)
			syn[47], synack[47], ack[47] = 0x02, 0x12, 0x10
			verdict(t, m, direction.reverse, synack, 2)
			verdict(t, m, direction.forward, syn, ^uint32(0))
			verdict(t, m, direction.reverse, synack, ^uint32(0))
			verdict(t, m, direction.forward, ack, ^uint32(0))

			key := Key{Family: 4, Protocol: 6, SourcePort: 1234, DestinationPort: 443, Padding: direction.hook}
			copy(key.Source[:], []byte{10, 0, 0, 1})
			copy(key.Destination[:], []byte{10, 0, 0, 2})
			type connectionState struct {
				Lock, Stage         uint32
				Last                uint64
				Generation, Padding uint32
			}
			states := m.collection.Maps["connections"]
			var established connectionState
			if err := states.Lookup(key, &established); err != nil {
				t.Fatal(err)
			}
			if established.Stage != 3 {
				t.Fatalf("handshake did not establish connection: %+v", established)
			}
			for attempt := 0; attempt < 2; attempt++ {
				verdict(t, m, direction.reverse, synack, ^uint32(0))
				var after connectionState
				if err := states.Lookup(key, &after); err != nil {
					t.Fatal(err)
				}
				if after.Stage != 3 || after.Generation != established.Generation {
					t.Fatalf("SYN/ACK retransmission changed established state: %+v", after)
				}
			}
			reply := transportPacket(true, 6)
			reply[47] = 0x18
			verdict(t, m, direction.reverse, reply, ^uint32(0))
			verdict(t, m, direction.forward, synack, 2)
			for _, flags := range []byte{0x13, 0x16} {
				invalid := transportPacket(true, 6)
				invalid[47] = flags
				verdict(t, m, direction.reverse, invalid, 2)
			}
			for _, guard := range []string{"expired", "generation", "closing", "inactive", "retiring"} {
				t.Run(guard, func(t *testing.T) {
					state := established
					switch guard {
					case "expired":
						state.Last -= 301000000000
					case "generation":
						state.Generation++
					case "closing":
						state.Stage = 4
					case "inactive":
						state.Stage = 0
					case "retiring":
						state.Stage = 5
					}
					if err := states.Update(key, state, ebpf.UpdateAny); err != nil {
						t.Fatal(err)
					}
					verdict(t, m, direction.reverse, synack, 2)
				})
			}
		})
	}
}
