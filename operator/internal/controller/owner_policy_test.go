package controller

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func ownerFixture(t *testing.T) token.Payload {
	t.Helper()
	var p token.Payload
	raw, err := os.ReadFile("../../pkg/token/testdata/owner-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p.IssuedAt = time.Now().Unix() - 1
	p.ExpiresAt = p.IssuedAt + 120
	return p
}

func TestOwnerDerivationAndProjection(t *testing.T) {
	pub, priv, err := platform.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	payload := ownerFixture(t)
	raw := mintToken(t, priv, payload)
	agent := "test.invalid/agent@sha256:" + strings.Repeat("1", 64)
	spec, err := DeriveOwnerPolicy(raw, pub, agent, "lab", "", "probe")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Derivation.DerivationVersion != token.GPUOwnerProfile || spec.Derivation.PolicyHash != "f86f4e056f63e04fad45dc9a4b2f236b658b68d2f3788d33c06bdc7a9f494948" {
		t.Fatal("owner vector mismatch", spec.Derivation.PolicyHash)
	}
	if spec.Derivation.EvidenceHash != spec.Binding.GPUAssignmentHash || spec.Binding.GPUAssignmentHash != payload.GPUAccessRequest.AssignmentSHA256 ||
		!reflect.DeepEqual(spec.OwnerRequirements, (*api.OwnerRequirements)(payload.OwnerRequirements)) {
		t.Fatal("changed owner or assignment")
	}

	ctx := context.Background()
	d := &upstream.AIPlacementDecision{
		ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: "lab", UID: "decision", Annotations: map[string]string{token.AnnotationKey: raw}},
		Spec:       upstream.AIPlacementDecisionSpec{TargetRef: upstream.ObjectRef{Name: "probe", Namespace: "lab"}}, Status: upstream.AIPlacementDecisionStatus{Decision: "allow"},
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(d, trustAnchorConfigMap("system", "pub", "hex", platform.PubKeyToHex(pub))).WithStatusSubresource(&api.RuntimeSecurityPolicy{}, d).Build()
	r := AIPlacementDecisionReconciler{Client: c, AgentImageDigest: agent, TrustAnchorNamespace: "system", TrustAnchorConfigMapName: "pub", TrustAnchorConfigMapKey: "hex", RequireOwner: true}
	key := types.NamespacedName{Name: "lab", Namespace: "lab"}
	get := func() *api.RuntimeSecurityPolicy {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
		p := &api.RuntimeSecurityPolicy{}
		if err := c.Get(ctx, key, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := get()
	if !reflect.DeepEqual(p.Spec, spec) || p.Status.Decision != "active" {
		t.Fatal("CLI and reconciler disagree")
	}
	p.Generation = 1
	if err = c.Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	p = get()
	p.Status.Attestation = &api.AttestationStatus{Generation: p.Generation, PodUID: payload.PodUID, DecisionHash: spec.Derivation.DecisionHash, PolicyHash: spec.Derivation.PolicyHash, Allowed: false, Reason: "GPUProofMissing", VM: api.ComponentStatus{State: "valid"}, GPU: api.ComponentStatus{State: "absent"}}
	if err = c.Status().Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	p = get()
	if p.Status.Attestation == nil || p.Status.Attestation.Reason != "GPUProofMissing" || !reflect.DeepEqual(p.Spec, spec) {
		t.Fatal("status changed immutable challenge or was lost")
	}
	old := p.DeepCopy()
	p.Status.Attestation.Generation++
	p.Status.Attestation.Allowed = true
	if old.Status.Attestation.Allowed {
		t.Fatal("attestation was shallow copied")
	}
	if err = c.Status().Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	if get().Status.Attestation != nil {
		t.Fatal("stale projection retained")
	}
	if err := c.Get(ctx, key, d); err != nil {
		t.Fatal(err)
	}
	payload.OwnerRequirements = nil
	d.Annotations[token.AnnotationKey] = mintToken(t, priv, payload)
	if verdict, _, _, _ := r.evaluate(ctx, d); verdict != verdictRejected {
		t.Fatal("legacy accepted in owner deployment")
	}
	if _, err := DeriveOwnerPolicy(d.Annotations[token.AnnotationKey], pub, agent, "lab", "", "probe"); err == nil {
		t.Fatal("legacy accepted by projection")
	}
}

func TestOwnerLedger(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).Build()
	r := AIPlacementDecisionReconciler{Client: c, TrustAnchorNamespace: "system"}
	d := &upstream.AIPlacementDecision{ObjectMeta: metav1.ObjectMeta{Name: "d-lab", Namespace: "rg-h0", UID: "d-uid"}}
	reserve := func(p token.Payload) error { return r.reserveDecision(context.Background(), d, p) }
	p := ownerFixture(t)
	if reserve(p) != nil || reserve(p) != nil {
		t.Fatal("idempotent verified decision rejected")
	}
	p.OwnerRequirements.OPADecisionID = "new-id"
	if reserve(p) == nil {
		t.Fatal("same nonce reused for another owner decision")
	}
	p.DecisionVersion++
	p.DecisionNonce = "new-nonce"
	if err := reserve(p); err != nil {
		t.Fatal("fresh decision rejected", err)
	}
	p.DecisionVersion++
	p.DecisionNonce = "next"
	p.OwnerRequirements.Profile = token.OwnerProfileControl
	p.OwnerRequirements.GPUUEIDSHA256 = ""
	p.OwnerRequirements.VMPCRSHA256 = ""
	if !isRollbackError(reserve(p)) {
		t.Fatal("enriched profile downgraded")
	}
	p.OwnerRequirements = nil
	if !isRollbackError(reserve(p)) {
		t.Fatal("owner requirements stripped")
	}
}
