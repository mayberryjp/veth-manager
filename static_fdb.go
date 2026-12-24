package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const defaultFDBState = "/var/lib/veth-manager/static-fdb.json"

type staticFDBEntry struct {
	ContainerID string `json:"container_id"`
	NetworkID   string `json:"network_id"`
	EndpointID  string `json:"endpoint_id"`
	Bridge      string `json:"bridge"`
	BridgeIndex int    `json:"bridge_ifindex"`
	Port        link   `json:"port"`
	MAC         string `json:"mac"`
}

func (e staticFDBEntry) key() string {
	return e.ContainerID + "\x00" + e.NetworkID + "\x00" + e.EndpointID
}

type staticFDBRecord struct {
	Entry   staticFDBEntry `json:"entry"`
	Pending bool           `json:"pending"`
}

type staticFDBState struct {
	Version int                        `json:"version"`
	BootID  string                     `json:"boot_id"`
	Records map[string]staticFDBRecord `json:"records"`
}

type staticFDBPresence int

const (
	fdbAbsent staticFDBPresence = iota
	fdbDynamic
	fdbStatic
)

type staticFDBBackend interface {
	inspectFDB(context.Context, staticFDBEntry) (staticFDBPresence, error)
	addFDB(context.Context, staticFDBEntry) error
	deleteFDB(context.Context, staticFDBEntry) error
}

type staticFDBManager struct {
	backend staticFDBBackend
	path    string
	bootID  func() (string, error)
	state   *staticFDBState
}

func validStaticFDBEntry(e staticFDBEntry) error {
	mac, err := net.ParseMAC(e.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || strings.EqualFold(mac.String(), "00:00:00:00:00:00") {
		return fmt.Errorf("invalid unicast endpoint MAC %q", e.MAC)
	}
	if e.ContainerID == "" || e.NetworkID == "" || e.EndpointID == "" || e.Bridge == "" ||
		e.BridgeIndex <= 0 || e.Port.Index <= 0 || e.Port.Peer <= 0 ||
		e.Port.Info.Kind != "veth" || e.Port.Master != e.Bridge {
		return fmt.Errorf("invalid static FDB endpoint identity")
	}
	return nil
}

func (m *staticFDBManager) load() error {
	if m.state != nil {
		return nil
	}
	bootID, err := m.bootID()
	if err != nil {
		return fmt.Errorf("read static FDB boot identity: %w", err)
	}
	if bootID == "" {
		return fmt.Errorf("empty static FDB boot identity")
	}
	state := &staticFDBState{Version: 1, BootID: bootID, Records: make(map[string]staticFDBRecord)}
	data, err := os.ReadFile(m.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read static FDB state: %w", err)
	}
	if err == nil {
		state = &staticFDBState{}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(state); err != nil {
			return fmt.Errorf("decode static FDB state: %w", err)
		}
		if err := decoder.Decode(new(interface{})); err != io.EOF {
			return fmt.Errorf("static FDB state must contain one JSON document")
		}
		if state.Version != 1 || state.BootID == "" || state.Records == nil {
			return fmt.Errorf("invalid static FDB state")
		}
		if state.BootID != bootID {
			m.state = &staticFDBState{Version: 1, BootID: bootID, Records: make(map[string]staticFDBRecord)}
			return nil
		}
		for key, record := range state.Records {
			if err := validStaticFDBEntry(record.Entry); err != nil || key != record.Entry.key() {
				return fmt.Errorf("invalid static FDB state entry %q", key)
			}
		}
	}
	m.state = state
	return nil
}

func (m *staticFDBManager) save() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0700); err != nil {
		return fmt.Errorf("create static FDB state directory: %w", err)
	}
	if err := writeJSONAtomic(m.path, m.state, 0600); err != nil {
		return fmt.Errorf("save static FDB state: %w", err)
	}
	return nil
}

func (m *staticFDBManager) sync(ctx context.Context, desired []staticFDBEntry, complete, dryRun bool, validate func(context.Context, staticFDBEntry) error) error {
	if m.state == nil && len(desired) == 0 {
		if _, err := os.Stat(m.path); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("inspect static FDB state: %w", err)
		}
	}
	if err := m.load(); err != nil {
		return err
	}
	wanted := make(map[string]staticFDBEntry, len(desired))
	for _, entry := range desired {
		if err := validStaticFDBEntry(entry); err != nil {
			return err
		}
		if _, exists := wanted[entry.key()]; exists {
			return fmt.Errorf("duplicate static FDB endpoint %q", entry.key())
		}
		wanted[entry.key()] = entry
	}
	for _, entry := range desired {
		if err := validate(ctx, entry); err != nil {
			return fmt.Errorf("revalidate static FDB endpoint: %w", err)
		}
	}
	var problems []error
	if complete {
		keys := make([]string, 0, len(m.state.Records))
		for key := range m.state.Records {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			record := m.state.Records[key]
			next, exists := wanted[key]
			if exists && sameStaticFDBEntry(record.Entry, next) {
				continue
			}
			if dryRun {
				continue
			}
			presence, err := m.backend.inspectFDB(ctx, record.Entry)
			if err != nil {
				problems = append(problems, fmt.Errorf("inspect stale static FDB entry: %w", err))
				continue
			}
			if presence == fdbStatic {
				if record.Pending {
					problems = append(problems, fmt.Errorf("cannot safely remove unconfirmed static FDB entry for %s", record.Entry.MAC))
					continue
				}
				record.Pending = true
				m.state.Records[key] = record
				if err := m.save(); err != nil {
					record.Pending = false
					m.state.Records[key] = record
					problems = append(problems, err)
					continue
				}
				if err := m.backend.deleteFDB(ctx, record.Entry); err != nil {
					problems = append(problems, fmt.Errorf("remove static FDB entry: %w", err))
					continue
				}
			}
			delete(m.state.Records, key)
			if err := m.save(); err != nil {
				m.state.Records[key] = record
				problems = append(problems, err)
			}
		}
	}
	for _, entry := range desired {
		key := entry.key()
		record, owned := m.state.Records[key]
		if owned && !sameStaticFDBEntry(record.Entry, entry) {
			problems = append(problems, fmt.Errorf("previous static FDB entry for %s has not been removed", entry.MAC))
			continue
		}
		presence, err := m.backend.inspectFDB(ctx, entry)
		if err != nil {
			problems = append(problems, fmt.Errorf("inspect static FDB entry for %s: %w", entry.MAC, err))
			continue
		}
		if owned && record.Pending && presence == fdbStatic {
			problems = append(problems, fmt.Errorf("cannot confirm ownership of pending static FDB entry for %s", entry.MAC))
			continue
		}
		if presence == fdbStatic || dryRun {
			continue
		}
		if !owned || !record.Pending {
			previous := record
			record = staticFDBRecord{Entry: entry, Pending: true}
			m.state.Records[key] = record
			if err := m.save(); err != nil {
				if owned {
					m.state.Records[key] = previous
				} else {
					delete(m.state.Records, key)
				}
				problems = append(problems, err)
				continue
			}
		}
		if err := validate(ctx, entry); err != nil {
			problems = append(problems, fmt.Errorf("revalidate static FDB endpoint: %w", err))
			continue
		}
		if err := m.backend.addFDB(ctx, entry); err != nil {
			problems = append(problems, fmt.Errorf("add static FDB entry for %s: %w", entry.MAC, err))
			continue
		}
		record.Pending = false
		m.state.Records[key] = record
		if err := m.save(); err != nil {
			record.Pending = true
			m.state.Records[key] = record
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

func sameStaticFDBEntry(a, b staticFDBEntry) bool {
	return a.ContainerID == b.ContainerID && a.NetworkID == b.NetworkID && a.EndpointID == b.EndpointID &&
		a.Bridge == b.Bridge && a.BridgeIndex == b.BridgeIndex && a.Port.Index == b.Port.Index &&
		a.Port.Peer == b.Port.Peer && a.Port.Master == b.Port.Master &&
		strings.EqualFold(a.Port.Address, b.Port.Address) && strings.EqualFold(a.MAC, b.MAC)
}
