package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeStaticFDB struct {
	entries   map[string]staticFDBPresence
	added     []staticFDBEntry
	deleted   []staticFDBEntry
	err       error
	deleteErr error
}

func testFDBBootID() (string, error) { return "test-boot", nil }

func fdbTestKey(e staticFDBEntry) string {
	return fmt.Sprintf("%d/%d/%s", e.BridgeIndex, e.Port.Index, strings.ToLower(e.MAC))
}

func (f *fakeStaticFDB) inspectFDB(_ context.Context, e staticFDBEntry) (staticFDBPresence, error) {
	return f.entries[fdbTestKey(e)], f.err
}

func (f *fakeStaticFDB) addFDB(_ context.Context, e staticFDBEntry) error {
	if f.err != nil {
		return f.err
	}
	f.entries[fdbTestKey(e)] = fdbStatic
	f.added = append(f.added, e)
	return nil
}

func (f *fakeStaticFDB) deleteFDB(_ context.Context, e staticFDBEntry) error {
	if f.err != nil {
		return f.err
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.entries, fdbTestKey(e))
	f.deleted = append(f.deleted, e)
	return nil
}

func fdbFixture(t *testing.T) (*fakeDocker, *fakeLinks, reconciler, *fakeStaticFDB) {
	t.Helper()
	d, links, r := fixture()
	bridge := link{Index: 10, Name: "br-0123456789ab"}
	bridge.Info.Kind = "bridge"
	links.hs = append(links.hs, bridge)
	fdb := &fakeStaticFDB{entries: make(map[string]staticFDBPresence)}
	r.disableRenaming = true
	r.staticFDB = true
	r.fdb = &staticFDBManager{backend: fdb, path: filepath.Join(t.TempDir(), "fdb.json"), bootID: testFDBBootID}
	return d, links, r, fdb
}

func TestStaticFDBGlobalEnableAndOwnedCleanup(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	r.staticFDB = false
	if result, err := r.run(context.Background()); err != nil || len(fdb.added) != 0 || result.Mappings[0].StaticFDB {
		t.Fatalf("disabled static FDB modified entries: %+v err=%v", result, err)
	}
	r.staticFDB = true
	for i := 0; i < 2; i++ {
		result, err := r.run(context.Background())
		if err != nil || len(result.Mappings) != 1 || !result.Mappings[0].StaticFDB || len(fdb.added) != 1 {
			t.Fatalf("FDB was not reconciled idempotently: %+v adds=%d err=%v", result, len(fdb.added), err)
		}
	}
	if got := fdb.added[0]; got.MAC != "02:42:ac:12:00:02" || got.Port.Index != 42 || got.BridgeIndex != 10 {
		t.Fatalf("incorrect FDB target: %+v", got)
	}
	r.fdb = &staticFDBManager{backend: fdb, path: r.fdb.path, bootID: testFDBBootID}
	r.staticFDB = false
	if _, err := r.run(context.Background()); err != nil || len(fdb.deleted) != 1 {
		t.Fatalf("owned FDB entry was not removed after restart and disabling: deleted=%d err=%v", len(fdb.deleted), err)
	}
}

func TestStaticFDBExistingEntryIsNotAdopted(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	entry := staticFDBEntry{BridgeIndex: 10, Port: link{Index: 42}, MAC: "02:42:ac:12:00:02"}
	fdb.entries[fdbTestKey(entry)] = fdbStatic
	if _, err := r.run(context.Background()); err != nil || len(fdb.added) != 0 {
		t.Fatalf("existing static entry was modified: %v", err)
	}
	r.staticFDB = false
	if _, err := r.run(context.Background()); err != nil || len(fdb.deleted) != 0 || fdb.entries[fdbTestKey(entry)] != fdbStatic {
		t.Fatalf("external entry was removed: %v", err)
	}
}

func TestStaticFDBDryRunAndIncompleteDiscovery(t *testing.T) {
	d, _, r, fdb := fdbFixture(t)
	r.dryRun = true
	if _, err := r.run(context.Background()); err != nil || len(fdb.added) != 0 {
		t.Fatalf("dry run modified FDB: %v", err)
	}
	if _, err := os.Stat(r.fdb.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run wrote state: %v", err)
	}
	r.dryRun = false
	if _, err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.inspectErr = errors.New("Docker unavailable")
	if _, err := r.run(context.Background()); err == nil || len(fdb.deleted) != 0 {
		t.Fatalf("incomplete discovery removed an entry: %v", err)
	}
}

func TestStaticFDBAllManagedBridges(t *testing.T) {
	d, links, r, fdb := fdbFixture(t)
	c := d.cs["c1"]
	c.NetworkSettings.Networks["other"] = endpoint{NetworkID: "abcdef0123456789", EndpointID: "ep2", MacAddress: "02:42:ac:12:00:03"}
	d.cs["c1"] = c
	d.ns["abcdef0123456789"] = network{ID: "abcdef0123456789", Driver: "bridge"}
	bridge := link{Index: 11, Name: "br-abcdef012345"}
	bridge.Info.Kind = "bridge"
	links.hs = append(links.hs, bridge, veth(43, 3, "veth_other", "02:42:aa:00:00:02", bridge.Name))
	links.inner[100] = append(links.inner[100], veth(3, 43, "eth8", "02:42:ac:12:00:03", ""))
	result, err := r.run(context.Background())
	if err != nil || len(result.Mappings) != 2 || len(fdb.added) != 2 {
		t.Fatalf("did not manage both bridge endpoints: %+v adds=%d err=%v", result, len(fdb.added), err)
	}
}

func TestStaticFDBAppliesToAllManagedContainers(t *testing.T) {
	d, links, r, fdb := fdbFixture(t)
	second := d.cs["c1"]
	second.ID, second.Name, second.State.Pid = "c2", "/second", 101
	second.Config.Labels = map[string]string{labelKey: "veth_second"}
	second.NetworkSettings.Networks = map[string]endpoint{
		"lan": {NetworkID: "0123456789abcdef", EndpointID: "ep2", MacAddress: "02:42:ac:12:00:03"},
	}
	d.cs[second.ID] = second
	unmanaged := second
	unmanaged.ID, unmanaged.Name = "c3", "/unmanaged"
	unmanaged.Config.Labels = nil
	d.cs[unmanaged.ID] = unmanaged
	links.hs = append(links.hs, veth(43, 3, "veth_second", "02:42:aa:00:00:02", "br-0123456789ab"))
	links.inner[101] = []link{veth(3, 43, "eth0", "02:42:ac:12:00:03", "")}
	result, err := r.run(context.Background())
	if err != nil || len(result.Mappings) != 2 || len(fdb.added) != 2 ||
		!result.Mappings[0].StaticFDB || !result.Mappings[1].StaticFDB {
		t.Fatalf("global setting did not select all managed containers: %+v adds=%d err=%v", result, len(fdb.added), err)
	}
}

func TestStaticFDBPendingOwnership(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	if _, err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for key, record := range r.fdb.state.Records {
		record.Pending = true
		r.fdb.state.Records[key] = record
	}
	r.staticFDB = false
	if _, err := r.run(context.Background()); err == nil || len(fdb.deleted) != 0 {
		t.Fatalf("ambiguous pending entry was removed: %v", err)
	}
}

func TestStaticFDBAmbiguousRemovalIsNotRetried(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	if _, err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.staticFDB = false
	fdb.deleteErr = errors.New("delete outcome unknown")
	if _, err := r.run(context.Background()); err == nil {
		t.Fatal("uncertain removal was not reported")
	}
	fdb.deleteErr = nil
	r.fdb = &staticFDBManager{backend: fdb, path: r.fdb.path, bootID: testFDBBootID}
	if _, err := r.run(context.Background()); err == nil || len(fdb.deleted) != 0 {
		t.Fatalf("ambiguous entry was removed after restart: %v", err)
	}
}

func TestStaticFDBPromotesLearnedEntry(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	entry := staticFDBEntry{BridgeIndex: 10, Port: link{Index: 42}, MAC: "02:42:ac:12:00:02"}
	fdb.entries[fdbTestKey(entry)] = fdbDynamic
	if _, err := r.run(context.Background()); err != nil || len(fdb.added) != 1 || fdb.entries[fdbTestKey(entry)] != fdbStatic {
		t.Fatalf("learned entry was not converted to static: %v", err)
	}
}

func TestStaticFDBDoesNotClaimEntriesAfterReboot(t *testing.T) {
	_, _, r, fdb := fdbFixture(t)
	if _, err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}

	r.staticFDB = false
	r.fdb = &staticFDBManager{backend: fdb, path: r.fdb.path, bootID: func() (string, error) { return "new-boot", nil }}
	if _, err := r.run(context.Background()); err != nil || len(fdb.deleted) != 0 {
		t.Fatalf("previous-boot ownership was used to remove an entry: %v", err)
	}
}

func TestStaticFDBRejectsEndpointChangedBeforeMutation(t *testing.T) {
	d, _, r, fdb := fdbFixture(t)
	inspections := 0
	d.inspectHook = func(_ string, current container) container {
		inspections++
		if inspections >= 4 {
			original := current.NetworkSettings.Networks["lan"]
			original.MacAddress = "02:42:ac:12:00:99"
			current.NetworkSettings.Networks = map[string]endpoint{"lan": original}
		}
		return current
	}
	if _, err := r.run(context.Background()); err == nil || len(fdb.added) != 0 {
		t.Fatalf("changed endpoint allowed FDB mutation: adds=%d err=%v", len(fdb.added), err)
	}
}

func TestStaticFDBRejectsCorruptOwnershipState(t *testing.T) {
	for _, contents := range []string{
		`{}`,
		`{"version":1,"boot_id":"test-boot","records":{"bad":{}}}`,
	} {
		t.Run(contents, func(t *testing.T) {
			_, _, r, fdb := fdbFixture(t)
			if err := os.WriteFile(r.fdb.path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := r.run(context.Background()); err == nil || len(fdb.added) != 0 {
				t.Fatalf("corrupt ownership state allowed FDB mutation: %v", err)
			}
		})
	}
}
