// GPU-only retirement. This code runs under the same lock as grant and revocation.
package main

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"golang.org/x/sys/unix"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type gpuCandidate struct {
	uid    string
	target types.NamespacedName
	absent bool
}

type denyRetirer interface {
	RetireGPUOverride(uint64, func() error) error
}

// Retain every observed ID, including the sandbox and a parent fallback.
// A successful GPU grant subsequently narrows trackedPod.cgroupIDs to one leaf.
func (t *podTracker) rememberGPU(p *core.Pod, ids []uint64) {
	if t.gpuPending == nil {
		t.gpuPending = map[uint64]gpuCandidate{}
	}
	for _, id := range ids {
		t.gpuPending[id] = gpuCandidate{uid: string(p.UID), target: client.ObjectKeyFromObject(p)}
	}
}

func inventory(root string) (map[uint64]bool, error) {
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, fmt.Errorf("unsafe cgroup tree")
	}
	ids := map[uint64]bool{}
	err = filepath.WalkDir(root, func(p string, ent fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ent.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("aliased tree")
		}
		if !ent.IsDir() {
			return nil
		}
		id, err := cgroupmap.CgroupID(p)
		if err != nil {
			return err
		}
		if id == 0 || ids[id] {
			return fmt.Errorf("ambiguous cgroup ID")
		}
		ids[id] = true
		return nil
	})
	return ids, err
}

func hostInventory(root string) (map[uint64]bool, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(root, &stat); err != nil || stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, fmt.Errorf("require cgroup v2")
	}
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	hits := 0
	for _, row := range strings.Split(string(raw), "\n") {
		f := strings.Fields(row)
		if len(f) < 7 {
			continue
		}
		if strings.HasPrefix(f[4], root+"/") {
			return nil, fmt.Errorf("submount in cgroup view")
		}
		if f[4] == root && f[3] == "/" && strings.Contains(row, " - cgroup2 ") {
			hits++
		}
	}
	if hits != 1 {
		return nil, fmt.Errorf("require full cgroup mount")
	}
	return inventory(root)
}

func (t *podTracker) owned(id uint64, owner gpuCandidate) bool {
	if _, ok := t.resolver.PodUIDFor(id); ok {
		return true
	}
	for _, info := range t.tracked {
		if info.podUID == owner.uid || slices.Contains(info.cgroupIDs, id) || slices.Contains(info.pendingCleanup, id) {
			return true
		}
	}
	return false
}

func (t *podTracker) sweepGPU(ctx context.Context, log *slog.Logger, c client.Client, writer denyRetirer, scan func() (map[uint64]bool, error)) {
	if len(t.gpuPending) == 0 {
		return
	}
	var ids map[uint64]bool
	var err error
	for id, owner := range t.gpuPending {
		pending := owner
		pending.absent = false
		t.gpuPending[id] = pending
		if t.owned(id, owner) {
			continue
		}
		var pod core.Pod
		e := c.Get(ctx, owner.target, &pod)
		if e == nil && (pod.UID == "" || string(pod.UID) == owner.uid) {
			continue
		}
		if e != nil && !apierrors.IsNotFound(e) {
			log.Warn("hold GPU denial on API uncertainty", "error", e)
			continue
		}
		if ids == nil && err == nil {
			ids, err = scan()
		}
		if err != nil || ids == nil || ids[id] {
			if err != nil {
				log.Warn("hold GPU denial on incomplete inventory", "error", err)
			}
			continue
		}
		if !owner.absent {
			owner.absent = true
			t.gpuPending[id] = owner
			continue
		}
		errDelete := writer.RetireGPUOverride(id, func() error {
			latest, e := scan()
			if e != nil || latest == nil || latest[id] || t.owned(id, owner) {
				return fmt.Errorf("cgroup changed or unreadable")
			}
			return ctx.Err()
		})
		if errDelete != nil {
			log.Warn("hold GPU denial", "id", id, "error", errDelete)
			continue
		}
		delete(t.gpuPending, id)
		log.Info("confirmed retired GPU configuration absent", "id", id)
	}
}
