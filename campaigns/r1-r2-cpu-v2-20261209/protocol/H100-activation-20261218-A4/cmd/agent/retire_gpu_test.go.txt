package main

import (
	"context"
	"errors"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"io"
	core "k8s.io/api/core/v1"
	"log/slog"
	"os"
	"path/filepath"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"slices"
	"testing"
)

type retirement struct {
	deleted []uint64
	fail    bool
}

func (r *retirement) RetireGPUOverride(id uint64, gone func() error) error {
	if err := gone(); err != nil {
		return err
	}
	if r.fail {
		return os.ErrPermission
	}
	r.deleted = append(r.deleted, id)
	return nil
}

type failGet struct{ client.Client }

func (failGet) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("API unavailable")
}
func TestGPUClose(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ids, err := f.tracker.resolver.Track(string(f.pod.UID))
	f.must(err)
	if len(ids) != 2 {
		t.Fatal(ids)
	}
	f.tracker.rememberGPU(f.pod, ids)
	r := &retirement{}
	ctx := context.Background()
	scan := func() (map[uint64]bool, error) { return inventory(f.root) }
	check := func(c client.Client) {
		f.tracker.sweepGPU(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), c, r, scan)
	}
	for range 2 {
		check(f.c)
	}
	f.must(f.c.Delete(ctx, f.pod))
	for range 2 {
		check(f.c)
	}
	f.tracker.resolver.Untrack(string(f.pod.UID))
	for range 2 {
		check(f.c)
	}
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	f.must(os.Remove(filepath.Join(f.dir, "b")))
	check(f.c)
	check(failGet{f.c})
	check(f.c)
	if len(r.deleted) != 0 {
		t.Fatal("retired on live tree or API failure")
	}
	r.fail = true
	check(f.c)
	if len(f.tracker.gpuPending) != 2 {
		t.Fatal("lost retry")
	}
	r.fail = false
	check(f.c)
	check(f.c)
	check(f.c)
	slices.Sort(r.deleted)
	slices.Sort(ids)
	if !slices.Equal(r.deleted, ids) || len(f.tracker.gpuPending) != 0 {
		t.Fatal("did not retire both IDs exactly once")
	}
}
func TestGPUReassigned(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ctx := context.Background()
	f.must(f.c.Delete(ctx, f.pod))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, why := range []string{"new-owner", "live-before-delete", "missing-scan", "same-owner"} {
		id, err := cgroupmap.CgroupID(f.dir)
		f.must(err)
		r := &retirement{}
		f.tracker.rememberGPU(f.pod, []uint64{id})
		calls := 0
		scan := func() (map[uint64]bool, error) {
			calls++
			if why == "missing-scan" {
				return nil, os.ErrPermission
			}
			return map[uint64]bool{id: why == "live-before-delete" && calls >= 3}, nil
		}
		f.tracker.sweepGPU(ctx, log, f.c, r, scan)
		switch why {
		case "new-owner":
			f.tracker.tracked[f.key] = trackedPod{podUID: "another", cgroupIDs: []uint64{id}}
		case "same-owner":
			f.tracker.tracked[f.key] = trackedPod{podUID: string(f.pod.UID)}
		}
		f.tracker.sweepGPU(ctx, log, f.c, r, scan)
		delete(f.tracker.tracked, f.key)
		if len(r.deleted) != 0 {
			t.Fatal(why)
		}
	}
	if _, err := hostInventory(f.root); err == nil {
		t.Fatal("ordinary directory accepted as cgroup mount")
	}
}
func TestGPURetainsSandbox(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	f.tracker.rememberGPU(f.pod, []uint64{13185, 13272})
	f.tracker.rememberGPU(f.pod, []uint64{13272})
	if len(f.tracker.gpuPending) != 2 {
		t.Fatal("narrowing lost sandbox")
	}
	var p core.Pod
	p.UID = "new"
	f.tracker.rememberGPU(&p, []uint64{13272})
	if f.tracker.gpuPending[13272].uid != "new" || f.tracker.gpuPending[13272].absent {
		t.Fatal("stale owner")
	}
}
