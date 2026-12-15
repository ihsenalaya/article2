package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/loader"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

type leafWriter struct {
	grants map[uint64]bool
	deny   []uint64
	fail   uint64
}

func (w *leafWriter) ApplyPlan(p *policy.Plan) error {
	w.grants[p.CgroupID] = true
	return nil
}

func (w *leafWriter) RevokeCgroup(id uint64) (loader.Invalidation, error) {
	w.deny = append(w.deny, id)
	if w.fail == id {
		return loader.Invalidation{}, os.ErrPermission
	}
	delete(w.grants, id)
	return loader.Invalidation{Applied: true}, nil
}

type leafFixture struct {
	t         *testing.T
	root, dir string
	pod       *core.Pod
	p         *api.RuntimeSecurityPolicy
	key       types.NamespacedName
	c         client.Client
	tracker   *podTracker
	acc       *accumulator
	writer    *leafWriter
}

func (f *leafFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func newLeafFixture(t *testing.T, root string) *leafFixture {
	t.Helper()
	f := &leafFixture{t: t, root: root, dir: filepath.Join(root, "podsample"),
		tracker: newPodTracker(root), acc: newAccumulator(), writer: &leafWriter{grants: map[uint64]bool{}}}
	f.pod = &core.Pod{ObjectMeta: meta.ObjectMeta{Name: "pod", Namespace: "lab", UID: "sample"}, Spec: core.PodSpec{NodeName: "node"}}
	f.p = &api.RuntimeSecurityPolicy{ObjectMeta: meta.ObjectMeta{Name: "policy", Namespace: "lab", Generation: 1}}
	f.p.Spec.TargetRef = api.ObjectReference{Name: "pod", Namespace: "lab"}
	f.p.Spec.EnforcementMode = "enforce"
	f.p.Spec.Exec.AllowedPaths = []string{"/bin/sleep"}
	f.p.Spec.FileAccess.AllowedPathPrefixes = []string{"/etc/hosts"}
	f.p.Spec.NetworkEgress.AllowedCIDRs = []string{"127.0.0.1/32"}
	f.p.Spec.NetworkEgress.AllowedPorts = []int32{12345}
	f.key = client.ObjectKeyFromObject(f.p)
	scheme := runtime.NewScheme()
	f.must(core.AddToScheme(scheme))
	f.must(api.AddToScheme(scheme))
	f.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(f.pod, f.p).WithStatusSubresource(f.p).Build()
	f.must(os.Mkdir(f.dir, 0755))
	f.must(os.Mkdir(filepath.Join(f.dir, "a"), 0755))
	f.must(os.Mkdir(filepath.Join(f.dir, "b"), 0755))
	return f
}

func (f *leafFixture) run(w policyWriter) trackedPod {
	f.t.Helper()
	reconcileOnce(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), f.c, w, f.tracker, f.acc, "node", lsmdetect.ModeEnforce, trustConfig{})
	return f.tracker.tracked[f.key]
}

// Match the calibration sequence: two container leaves, parent alone,
// then policy withdrawal. All three are independently addressable IDs.
func TestLeafCleanupParentFallback(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	before := f.run(w)
	if len(before.cgroupIDs) != 2 || len(w.grants) != 2 {
		t.Fatal("missing initial grants")
	}
	for _, id := range before.cgroupIDs {
		f.acc.byCID[id] = counters{ExecAllowed: 1}
	}
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	f.must(os.Remove(filepath.Join(f.dir, "b")))
	parent, err := cgroupmap.CgroupID(f.dir)
	f.must(err)
	after := f.run(w)
	if !slices.Equal(after.cgroupIDs, []uint64{parent}) || !w.grants[parent] {
		t.Fatal("missing parent fallback")
	}
	if len(w.grants) != 1 || len(f.acc.byCID) != 0 {
		t.Errorf("retired leaves survived refresh: grants=%v counters=%v", w.grants, f.acc.byCID)
	}
	f.must(f.c.Delete(context.Background(), f.p))
	if f.run(w).revokedAt == nil || len(w.grants) != 0 {
		t.Errorf("stale grants after policy deletion: %v", w.grants)
	}
}

func TestLeafCleanupPartialShrink(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	ids := f.run(w).cgroupIDs
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	f.run(w)
	f.run(w)
	if !slices.Equal(w.deny, ids[:1]) || len(w.grants) != 1 || !w.grants[ids[1]] {
		t.Fatalf("invalidated=%v grants=%v", w.deny, w.grants)
	}
}

func TestLeafCleanupFailure(t *testing.T) {
	for _, removePolicy := range []bool{false, true} {
		name := "poll"
		if removePolicy {
			name = "withdrawal"
		}
		t.Run(name, func(t *testing.T) {
			f := newLeafFixture(t, t.TempDir())
			w := f.writer
			ids := f.run(w).cgroupIDs
			w.fail = ids[0]
			f.must(os.Remove(filepath.Join(f.dir, "a")))
			failed := f.run(w)
			if !failed.authorizationUnknown || failed.revokedAt != nil || w.grants[ids[1]] {
				t.Fatal("cleanup failure must withhold readiness and deny remaining leaf")
			}
			var p api.RuntimeSecurityPolicy
			f.must(f.c.Get(context.Background(), f.key, &p))
			if p.Status.EnforcementReadyAt != nil {
				t.Fatal("stale readiness")
			}
			if removePolicy {
				f.must(f.c.Delete(context.Background(), f.p))
				if f.run(w).revokedAt != nil {
					t.Fatal("premature revocation")
				}
			}
			w.fail = 0
			next := f.run(w)
			if w.grants[ids[0]] || w.grants[ids[1]] == removePolicy || (next.revokedAt != nil) != removePolicy || next.authorizationUnknown {
				t.Fatalf("failed retry: %+v grants=%v", next, w.grants)
			}
		})
	}
}

func TestLeafCleanupTermination(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	f.run(w)
	var pod core.Pod
	f.must(f.c.Get(context.Background(), client.ObjectKeyFromObject(f.pod), &pod))
	pod.Finalizers = []string{"example.org/hold"}
	f.must(f.c.Update(context.Background(), &pod))
	f.must(f.c.Delete(context.Background(), &pod))
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	f.must(os.Remove(filepath.Join(f.dir, "b")))
	info := f.run(w)
	if !info.authorizationUnknown || len(w.grants) != 0 {
		t.Fatal("terminating Pod retained or acquired grants")
	}
}

func TestLeafCleanupNewOwner(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	ids := f.run(w).cgroupIDs
	// Move one test directory without changing its inode to model another
	// UID acquiring that ID before the old Pod is reconciled.
	other := filepath.Join(f.root, "podother")
	f.must(os.Mkdir(other, 0755))
	f.must(os.Rename(filepath.Join(f.dir, "a"), filepath.Join(other, "a")))
	_, err := f.tracker.resolver.Track("other")
	f.must(err)
	f.acc.byCID[ids[0]] = counters{ExecAllowed: 1}
	f.run(w)
	f.must(f.c.Delete(context.Background(), f.p))
	f.run(w)
	if !slices.Equal(w.deny, ids[1:]) || !w.grants[ids[0]] || f.acc.byCID[ids[0]].ExecAllowed != 1 {
		t.Fatal("new owner's grant or counters changed")
	}
}

func TestLeafCleanupReplacement(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	f.run(w)
	f.must(f.c.Delete(context.Background(), f.pod))
	replacement := f.pod.DeepCopy()
	replacement.ResourceVersion = ""
	replacement.UID = "replacement"
	f.must(f.c.Create(context.Background(), replacement))
	f.must(os.Mkdir(filepath.Join(f.root, "podreplacement"), 0755))
	next := f.run(w)
	if next.podUID != "replacement" || len(w.grants) != 1 || !w.grants[next.cgroupIDs[0]] || len(w.deny) != 2 || f.tracker.resolver.Len() != 1 {
		t.Fatal("previous Pod mappings or grants survived replacement")
	}
}

func TestLeafCleanupWatchRetry(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	ids := f.run(w).cgroupIDs
	w.fail = ids[0]
	f.must(os.Remove(filepath.Join(f.dir, "a")))
	f.must(os.Remove(filepath.Join(f.dir, "b")))
	pending := f.run(w)
	if !slices.Equal(pending.pendingCleanup, ids[:1]) || w.grants[ids[1]] {
		t.Fatal("failed retirement lost or second leaf skipped")
	}
	w.fail = 0
	f.tracker.mu.Lock()
	defer f.tracker.mu.Unlock()
	revokeTrackedPolicyLocked(slog.New(slog.NewTextHandler(io.Discard, nil)), f.tracker, w, f.key, "watch")
	final := f.tracker.tracked[f.key]
	if len(w.grants) != 0 || len(final.pendingCleanup) > 0 || final.revokedAt == nil || final.authorizationUnknown {
		t.Fatal("watch did not finish cleanup")
	}
}

// An earlier denial cannot attest to a newly discovered leaf whose
// invalidation failed during termination.
func TestLeafCleanupPriorRevocation(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	w := f.writer
	f.run(w)
	f.tracker.mu.Lock()
	revokeTrackedPolicyLocked(slog.New(slog.NewTextHandler(io.Discard, nil)), f.tracker, w, f.key, "watch")
	f.tracker.mu.Unlock()
	var pod core.Pod
	f.must(f.c.Get(context.Background(), client.ObjectKeyFromObject(f.pod), &pod))
	pod.Finalizers = []string{"example.org/hold"}
	f.must(f.c.Update(context.Background(), &pod))
	f.must(f.c.Delete(context.Background(), &pod))
	extra := filepath.Join(f.dir, "extra")
	f.must(os.Mkdir(extra, 0755))
	id, err := cgroupmap.CgroupID(extra)
	f.must(err)
	w.fail = id
	next := f.run(w)
	if next.revokedAt != nil || !next.authorizationUnknown {
		t.Fatal("previous revocation masked a new failure")
	}
	f.must(f.c.Delete(context.Background(), f.p))
	w.fail = 0
	if f.run(w).revokedAt == nil {
		t.Fatal("withdrawal retry did not complete")
	}
}
