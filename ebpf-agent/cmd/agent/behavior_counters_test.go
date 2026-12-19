package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
)

func TestExplicitDestinationAndDenialCounters(t *testing.T) {
	acc := newAccumulator()
	// Synthetic event records from two tracked cgroups and a third,
	// unrelated cgroup. The legacy connect and file counters stay zero.
	for _, id := range []uint64{100, 200, 300} {
		for _, kind := range []uint8{6, 7, 8} {
			for _, decision := range []uint8{0, 1, 2} {
				acc.handle(bpfobjs.AgentEvent{CgroupId: id, Type: kind, Decision: decision})
			}
		}
	}
	got := acc.snapshotAll([]uint64{100, 200})
	want := counters{SendmsgAllowed: 2, SendmsgDenied: 4, SocketCreateDenied: 4, BindMountDenied: 4}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&api.RuntimePlacementEvidence{}).Build()
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key := types.NamespacedName{Name: "policy", Namespace: "workloads"}
	info := trackedPod{podUID: "pod", cgroupIDs: []uint64{100, 200}, policyGeneration: 1}
	_, _, ok := emitEvidence(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), c, key, info, acc, priv,
		"agent-digest", "node", key.Namespace, api.EvidenceModeSimulated, "epoch", "hooks", time.Now(), 0, 0)
	if !ok {
		t.Fatal("counter evidence was not emitted")
	}
	var report api.RuntimePlacementEvidence
	if err := c.Get(ctx, key, &report); err != nil {
		t.Fatal(err)
	}
	payload := evidence.PayloadFromObject(&report)
	if payload.Conformance != "violation" || payload.Behavior != want {
		t.Fatalf("unexpected projection %s, %+v", payload.Conformance, payload.Behavior)
	}
	if err := evidence.Verify(pub, payload, evidence.SignatureFromObject(&report)); err != nil {
		t.Fatal(err)
	}
}
