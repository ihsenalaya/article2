package main

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/loader"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
)

// In the isolated guest only, the single agent owns all three rule tables.
// Read the live kernel keys independently of the loader's in-memory index.
func TestGuestLeafCleanup(t *testing.T) {
	if os.Getenv("RG_DISPOSABLE_GUEST") != "1" || os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" {
		t.Skip("requires disposable test guest")
	}
	f := newLeafFixture(t, "/sys/fs/cgroup")
	a, err := loader.Load(lsmdetect.ModeEnforce)
	f.must(err)
	defer a.Close()
	tables := map[string]*ebpf.Map{"exec_rules": nil, "file_rules": nil, "net_rules": nil}
	var id ebpf.MapID
	for {
		id, err = ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		f.must(err)
		m, err := ebpf.NewMapFromID(id)
		f.must(err)
		info, err := m.Info()
		f.must(err)
		if old, ok := tables[info.Name]; ok {
			wantSize := uint32(16)
			if info.Name == "net_rules" {
				wantSize = 32
			}
			if old != nil || info.KeySize != wantSize {
				t.Fatalf("unexpected table %s", info.Name)
			}
			tables[info.Name] = m
			defer m.Close()
		} else {
			m.Close()
		}
	}
	check := func(stage string, want []uint64) {
		t.Helper()
		want = slices.Sorted(slices.Values(want))
		for _, name := range []string{"exec_rules", "file_rules", "net_rules"} {
			m := tables[name]
			if m == nil {
				t.Fatalf("missing %s", name)
			}
			it := m.Iterate()
			// Network trie keys place the cgroup after the LPM header.
			offset := 0
			if name == "net_rules" {
				offset = 8
			}
			key := make([]byte, m.KeySize())
			var value [8]byte
			var got []uint64
			for it.Next(&key, &value) {
				if value[0] != 1 {
					t.Fatalf("expected explicit allow in %s", name)
				}
				got = append(got, binary.LittleEndian.Uint64(key[offset:]))
			}
			f.must(it.Err())
			slices.Sort(got)
			t.Logf("%s %s IDs=%v", stage, name, got)
			if !slices.Equal(got, want) {
				t.Fatalf("expected %v", want)
			}
		}
	}
	before := f.run(a)
	if len(before.cgroupIDs) != 2 {
		t.Fatal("missing initial leaf IDs")
	}
	check("two-leaves", before.cgroupIDs)
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	check("one-leaf", f.run(a).cgroupIDs)
	f.must(os.Remove(filepath.Join(f.dir, "b")))
	parent := f.run(a)
	if len(parent.cgroupIDs) != 1 {
		t.Fatal("missing parent")
	}
	check("parent", parent.cgroupIDs)
	f.must(f.c.Delete(context.Background(), f.p))
	if f.run(a).revokedAt == nil {
		t.Fatal("missing revocation")
	}
	check("withdrawn", nil)
}
