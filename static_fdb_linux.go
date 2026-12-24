//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func staticFDBBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func inspectStaticFDB(ctx context.Context, h *netlink.Handle, entry staticFDBEntry, requirePort bool) (staticFDBPresence, error) {
	links, err := routeLinks(ctx, h)
	if err != nil {
		return fdbAbsent, err
	}
	var bridgeFound, portFound bool
	for _, current := range links {
		if current.Index == entry.BridgeIndex {
			if current.Name != entry.Bridge || current.Info.Kind != "bridge" {
				return fdbAbsent, fmt.Errorf("bridge identity changed")
			}
			bridgeFound = true
		}
		if current.Index == entry.Port.Index {
			if current.Peer != entry.Port.Peer || current.Master != entry.Bridge ||
				current.Info.Kind != "veth" || !strings.EqualFold(current.Address, entry.Port.Address) {
				return fdbAbsent, fmt.Errorf("bridge port identity changed")
			}
			portFound = true
		}
	}
	if !bridgeFound || !portFound {
		if requirePort {
			return fdbAbsent, fmt.Errorf("bridge or verified port disappeared")
		}
		return fdbAbsent, nil
	}
	bridge, err := h.LinkByIndex(entry.BridgeIndex)
	if err != nil {
		return fdbAbsent, err
	}
	br, ok := bridge.(*netlink.Bridge)
	if !ok || br.VlanFiltering == nil {
		return fdbAbsent, fmt.Errorf("cannot determine bridge VLAN filtering")
	}
	if *br.VlanFiltering {
		return fdbAbsent, fmt.Errorf("VLAN-filtering bridges are not supported for static FDB entries")
	}
	if err := routeTimeout(ctx, h); err != nil {
		return fdbAbsent, err
	}
	neighbors, err := h.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return fdbAbsent, err
	}
	for _, neighbor := range neighbors {
		if neighbor.MasterIndex != entry.BridgeIndex || neighbor.Vlan != 0 ||
			!strings.EqualFold(neighbor.HardwareAddr.String(), entry.MAC) {
			continue
		}
		if neighbor.LinkIndex != entry.Port.Index || neighbor.State&netlink.NUD_PERMANENT != 0 {
			return fdbAbsent, fmt.Errorf("conflicting bridge FDB entry for %s", entry.MAC)
		}
		if neighbor.Flags != 0 || neighbor.FlagsExt != 0 {
			return fdbAbsent, fmt.Errorf("bridge FDB entry for %s has externally managed flags", entry.MAC)
		}
		if neighbor.State&netlink.NUD_NOARP != 0 {
			return fdbStatic, nil
		}
		if neighbor.State != netlink.NUD_REACHABLE && neighbor.State != netlink.NUD_STALE {
			return fdbAbsent, fmt.Errorf("bridge FDB entry for %s has an unsupported state", entry.MAC)
		}
		return fdbDynamic, nil
	}
	return fdbAbsent, nil
}

func (nativeLinks) inspectFDB(ctx context.Context, entry staticFDBEntry) (staticFDBPresence, error) {
	var presence staticFDBPresence
	err := withRouteHandle(ctx, 0, func(h *netlink.Handle) (err error) {
		presence, err = inspectStaticFDB(ctx, h, entry, false)
		return err
	})
	return presence, err
}

func (nativeLinks) addFDB(ctx context.Context, entry staticFDBEntry) error {
	return withRouteHandle(ctx, 0, func(h *netlink.Handle) error {
		presence, err := inspectStaticFDB(ctx, h, entry, true)
		if err != nil {
			return err
		}
		if presence == fdbStatic {
			return fmt.Errorf("static FDB entry appeared before mutation")
		}
		mac, err := net.ParseMAC(entry.MAC)
		if err != nil {
			return err
		}
		if err := routeTimeout(ctx, h); err != nil {
			return err
		}
		if err := h.NeighSet(&netlink.Neigh{
			Family: unix.AF_BRIDGE, LinkIndex: entry.Port.Index, HardwareAddr: mac,
			Flags: netlink.NTF_MASTER, State: netlink.NUD_NOARP,
		}); err != nil {
			return err
		}
		presence, err = inspectStaticFDB(ctx, h, entry, true)
		if err != nil {
			return err
		}
		if presence != fdbStatic {
			return fmt.Errorf("static FDB entry was not verified after adding")
		}
		return nil
	})
}

func (nativeLinks) deleteFDB(ctx context.Context, entry staticFDBEntry) error {
	return withRouteHandle(ctx, 0, func(h *netlink.Handle) error {
		presence, err := inspectStaticFDB(ctx, h, entry, false)
		if err != nil || presence != fdbStatic {
			return err
		}
		mac, err := net.ParseMAC(entry.MAC)
		if err != nil {
			return err
		}
		if err := routeTimeout(ctx, h); err != nil {
			return err
		}
		if err := h.NeighDel(&netlink.Neigh{
			Family: unix.AF_BRIDGE, LinkIndex: entry.Port.Index, HardwareAddr: mac,
			Flags: netlink.NTF_MASTER,
		}); err != nil {
			return err
		}
		presence, err = inspectStaticFDB(ctx, h, entry, false)
		if err != nil {
			return err
		}
		if presence == fdbStatic {
			return fmt.Errorf("static FDB entry was not removed")
		}
		return nil
	})
}
