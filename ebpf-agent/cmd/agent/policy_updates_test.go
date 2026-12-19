package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

func TestWatchRevisionIgnoresStatusWrites(t *testing.T) {
	seen := watchedPolicies{}
	p := &api.RuntimeSecurityPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policy", Namespace: "ns", UID: "a", Generation: 1}}
	if !seen.changed(p) {
		t.Fatal("missed initial generation")
	}
	p.Status.AppliedPolicyGeneration = 1
	p.ResourceVersion = "20"
	if seen.changed(p) {
		t.Fatal("status update created a feedback loop")
	}
	p.Generation++
	if !seen.changed(p) {
		t.Fatal("missed spec change")
	}
	now := metav1.Now()
	p.DeletionTimestamp = &now
	if !seen.changed(p) || seen.changed(p) {
		t.Fatal("expected one termination transition")
	}
	p.UID = "b"
	if !seen.changed(p) {
		t.Fatal("missed a new UID at the same generation")
	}
}

// A point read can supersede a previously listed generation partway
// through the periodic scan. The list must never replay it afterwards.
type updateAfterList struct {
	client.Client
	advance func()
}

func (c updateAfterList) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.Client.List(ctx, list, opts...); err != nil {
		return err
	}
	c.advance()
	return nil
}

func TestRefreshInsideSweepUsesLatestGeneration(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	updates := make(chan types.NamespacedName, 1)
	c := updateAfterList{f.c, func() {
		f.must(f.c.Get(ctx, f.key, f.p))
		f.p.Generation++
		f.must(f.c.Update(ctx, f.p))
		updates <- f.key
	}}
	w := &recordingWriter{}
	reconcilePolicies(ctx, logger, c, w, f.tracker, f.acc, "node", lsmdetect.ModeEnforce, trustConfig{}, updates, nil)
	if w.plan == nil || w.plan.Generation != 2 || f.tracker.tracked[f.key].policyGeneration != 2 {
		t.Fatal("applied stale generation after a newer point read")
	}
	if filepath.Dir(w.plan.LeafPath) != f.dir {
		t.Fatalf("plan lost resolved cgroup path %q", w.plan.LeafPath)
	}
	f.must(f.c.Get(ctx, f.key, f.p))
	if f.p.Status.AppliedPolicyGeneration != 2 {
		t.Fatal("receipt mismatch")
	}
}

func TestPointRefreshOnlyReconcilesItsKey(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ctx := context.Background()
	other := types.NamespacedName{Name: "other", Namespace: f.key.Namespace}
	f.tracker.tracked[other] = trackedPod{podUID: "other", cgroupIDs: []uint64{55}}
	refresh := func() {
		reconcilePolicies(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), f.c, f.writer, f.tracker, f.acc, "node", lsmdetect.ModeEnforce, trustConfig{}, nil, &f.key)
	}
	refresh()
	if len(f.writer.grants) != 2 || f.tracker.tracked[other].revokedAt != nil {
		t.Fatal("targeted refresh changed unrelated policy")
	}
	f.must(f.c.Delete(ctx, f.p))
	refresh()
	if f.tracker.tracked[f.key].revokedAt == nil || len(f.writer.grants) != 0 || f.tracker.tracked[other].revokedAt != nil {
		t.Fatal("targeted deletion handled incorrectly")
	}
}

func TestPolicyUpdatesCoalesceAndPreserveDifferentKeys(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := workqueue.New()
	defer q.ShutDown()
	a := types.NamespacedName{Namespace: "a", Name: "p"}
	b := types.NamespacedName{Namespace: "b", Name: "p"}
	for i := 0; i < 600; i++ {
		q.Add(a)
	}
	q.Add(b)
	updates := policyUpdates(ctx, q)
	for _, want := range []types.NamespacedName{a, b} {
		select {
		case got := <-updates:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("watch key was lost")
		}
	}
}

func TestFirstObservationAndEvidenceKeepGeneration(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	initial := f.run(f.writer)
	id := initial.cgroupIDs[0]
	f.acc.handle(bpfobjs.AgentEvent{CgroupId: id, TimestampNs: 101, Type: 1})
	first := <-f.acc.firstObserved
	snapshot, frozen := snapshotEvidence(f.tracker, f.acc)
	f.must(f.c.Get(ctx, f.key, f.p))
	f.p.Generation++
	f.must(f.c.Update(ctx, f.p))
	recordFirstObservedOperation(ctx, logger, f.c, f.tracker, f.acc, first)
	f.must(f.c.Get(ctx, f.key, f.p))
	if f.p.Status.FirstObservedOperationMonotonicNs != nil {
		t.Fatal("assigned a timestamp to a different generation")
	}
	f.run(f.writer)
	f.acc.handle(bpfobjs.AgentEvent{CgroupId: id, TimestampNs: 202, Type: 1})
	recordFirstObservedOperation(ctx, logger, f.c, f.tracker, f.acc, first)
	f.must(f.c.Get(ctx, f.key, f.p))
	if f.p.Status.FirstObservedOperationMonotonicNs != nil {
		t.Fatal("attributed an old queued notification after reset")
	}
	recordFirstObservedOperation(ctx, logger, f.c, f.tracker, f.acc, <-f.acc.firstObserved)
	f.must(f.c.Get(ctx, f.key, f.p))
	if got := f.p.Status.FirstObservedOperationMonotonicNs; got == nil || *got != 202 {
		t.Fatal("missing timestamp of new generation")
	}
	if snapshot[f.key].policyGeneration != 1 || frozen.snapshotAll(initial.cgroupIDs).ExecAllowed != 1 || f.acc.snapshotAll(initial.cgroupIDs).ExecAllowed != 2 {
		t.Fatal("snapshot combined old identity and newer counters")
	}
}

type signaledWatch struct {
	client.WithWatch
	started chan struct{}
}

func (c signaledWatch) Watch(ctx context.Context, list client.ObjectList, opts ...client.ListOption) (watch.Interface, error) {
	w, err := c.WithWatch.Watch(ctx, list, opts...)
	if err == nil {
		select {
		case c.started <- struct{}{}:
		default:
		}
	}
	return w, err
}

// The fake API and writer use no kernel hooks or external cluster. Make
// the interval longer than the timeout to prove the watch drives updates.
func TestCPUWatchBetweenFullPolls(t *testing.T) {
	f := newLeafFixture(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	f.must(f.c.Delete(ctx, f.p))
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	q := workqueue.New()
	updates := policyUpdates(ctx, q)
	started, listed := make(chan struct{}, 1), make(chan struct{}, 1)
	ready := func(signal <-chan struct{}) {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for the fake API")
		case <-signal:
		}
	}
	var wg sync.WaitGroup
	defer func() { cancel(); q.ShutDown(); wg.Wait() }()
	wg.Add(1)
	go func() {
		defer wg.Done()
		watchPolicyLoop(ctx, logger, signaledWatch{f.c.(client.WithWatch), started}, f.tracker, f.writer, false, q)
	}()
	ready(started)
	wg.Add(1)
	go func() {
		defer wg.Done()
		pollLoop(ctx, logger, updateAfterList{f.c, func() { listed <- struct{}{} }}, f.writer, f.tracker, f.acc, "node", time.Hour, lsmdetect.ModeEnforce, trustConfig{}, updates)
	}()
	ready(listed)
	p := f.p.DeepCopy()
	p.ResourceVersion = ""
	f.must(f.c.Create(ctx, p))
	for gen := int64(1); gen <= 5; gen++ {
		if gen > 1 {
			p.Generation = gen
			f.must(f.c.Update(ctx, p))
		}
		for {
			f.must(f.c.Get(ctx, f.key, p))
			if p.Status.AppliedPolicyGeneration == gen {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("no readiness for generation %d before next poll", gen)
			case <-time.After(time.Millisecond):
			}
		}
	}
}
