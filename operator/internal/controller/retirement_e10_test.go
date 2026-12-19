package controller

import (
	"context"
	"encoding/json"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	crypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	. "github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"os"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"strings"
	"testing"
	"time"
)

func gpuPayload() Payload {
	h := strings.Repeat("a", 64)
	return Payload{
		DecisionID: "lab", DecisionEpoch: 1, DecisionVersion: 1, DecisionNonce: "unique", PodUID: "u",
		PodSpecHash: h, ImageDigest: "test.invalid/model@sha256:" + h, ModelDigest: h, NodeIdentity: "node",
		GPUIdentity: "GPU-11111111-2222-3333-4444-555555555555", RuntimeClass: "nvidia",
		EvidenceHash: h, PolicyHash: h, IssuedAt: time.Now().Unix() - 1, ExpiresAt: time.Now().Unix() + 120,
		ExecPolicyRequest:    &ExecPolicyRequest{DefaultAction: "deny", EnforcementMode: "enforce", AllowedPaths: []string{"/test/python"}},
		FilePolicyRequest:    &FilePolicyRequest{DefaultAction: "deny", AllowedPaths: []string{"/dev/null"}},
		NetworkPolicyRequest: &NetworkPolicyRequest{DefaultAction: "deny", AllowedCIDRs: []string{"192.0.2.1/32"}, AllowedPorts: []int32{443}},
		GPUAccessRequest:     &GPUAccessRequest{AssignmentSHA256: h, AllowedDevicePaths: []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"}},
	}
}

func TestE10Retirement(t *testing.T) {
	for _, variant := range []string{"original", "strict", "enriched", "changed-pin", "different-owner", "absent-owner", "different-pod", "different-target", "changed-policy", "changed-signed-D", "signature-error", "new-generation", "no-ledger", "unknown", "inactive", "other-namespace", "terminating", "stale-token"} {
		t.Run(variant, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			pub, priv, err := crypto.GenerateEd25519KeyPair()
			must(err)
			ns := "rg-h0"
			if variant == "other-namespace" {
				ns = "other"
			}
			payload := gpuPayload()
			owner := variant == "enriched" || variant == "changed-pin"
			if owner {
				raw, e := os.ReadFile("../../pkg/token/testdata/owner-v1.json")
				must(e)
				must(json.Unmarshal(raw, &payload))
				payload.IssuedAt = time.Now().Unix() - 1
				payload.ExpiresAt = payload.IssuedAt + 120
			}
			d := &upstream.AIPlacementDecision{ObjectMeta: metav1.ObjectMeta{Name: "d-lab", Namespace: ns, UID: "lab-uid", Annotations: map[string]string{AnnotationKey: mintToken(t, priv, payload)}}, Spec: upstream.AIPlacementDecisionSpec{TargetRef: upstream.ObjectRef{Name: "lab", Namespace: ns}}, Status: upstream.AIPlacementDecisionStatus{Decision: "allow"}}
			anchor := trustAnchorConfigMap("system", "pub", "hex", crypto.PubKeyToHex(pub))
			c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(d, anchor).WithStatusSubresource(&api.RuntimeSecurityPolicy{}, d).Build()
			r := AIPlacementDecisionReconciler{Client: c, AgentImageDigest: testAgentImageDigest, TrustAnchorNamespace: "system", TrustAnchorConfigMapName: "pub", TrustAnchorConfigMapKey: "hex", E10StrictRetirement: variant != "original", RequireOwner: owner}
			key := types.NamespacedName{Name: d.Name, Namespace: d.Namespace}
			reconcile := func() { _, e := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); must(e) }
			getP := func() *api.RuntimeSecurityPolicy {
				p := &api.RuntimeSecurityPolicy{}
				must(c.Get(ctx, key, p))
				return p
			}
			reconcile()
			p := getP()
			// Fake Kubernetes does not assign UID/generation or bump it on spec changes.
			p.Generation = 2
			p.UID = "p-lab"
			must(c.Update(ctx, p))
			reconcile()
			p = getP()
			if p.Status.Decision != "active" || p.Status.ObservedGeneration != 2 || p.Spec.EnforcementMode != "enforce" {
				t.Fatal("precondition")
			}
			start := p.DeepCopy()
			must(c.Get(ctx, key, d))
			d.Status.Decision = "revoked"
			must(c.Status().Update(ctx, d))
			switch variant {
			case "changed-pin":
				p.Spec.OwnerRequirements.VMPCRSHA256 = strings.Repeat("c", 64)
			case "different-owner":
				p.OwnerReferences[0].UID = "other"
			case "absent-owner":
				p.OwnerReferences = nil
			case "different-pod":
				p.Spec.Binding.PodUID = "other"
			case "different-target":
				d.Spec.TargetRef.Name = "other"
			case "changed-policy":
				p.Spec.DeviceAccess.AllowedDevicePaths = []string{"/dev/nvidia1"}
			case "changed-signed-D":
				payload.GPUAccessRequest.AllowedDevicePaths = []string{"/dev/nvidiactl"}
				d.Annotations[AnnotationKey] = mintToken(t, priv, payload)
			case "signature-error":
				d.Annotations[AnnotationKey] = "invalid"
			case "stale-token":
				payload.IssuedAt = time.Now().Unix() - 80
				payload.ExpiresAt = time.Now().Unix() - 5
				d.Annotations[AnnotationKey] = mintToken(t, priv, payload)
			case "new-generation":
				p.Generation++
			case "no-ledger":
				r.TrustAnchorNamespace = "no-ledger"
				cm := trustAnchorConfigMap("no-ledger", "pub", "hex", crypto.PubKeyToHex(pub))
				must(c.Create(ctx, cm))
			case "unknown":
				d.Status.Decision = "unknown"
			case "inactive":
				p.Status.Decision = "pending"
			case "terminating":
				ts := metav1.Now()
				p.DeletionTimestamp = &ts
			}
			if variant != "strict" && variant != "original" && variant != "enriched" {
				if r.retiringGPU(ctx, d, p) {
					t.Fatal("accepted inconsistent " + variant)
				}
				return
			}
			reconcile()
			end := getP()
			same := equality.Semantic.DeepEqual(start.Spec, end.Spec)
			if same != (variant == "strict" || variant == "enriched") {
				t.Fatalf("spec unchanged = %t", same)
			}
			for i := 0; i < 2; i++ {
				v := meta.FindStatusCondition(end.Status.Conditions, "Verified")
				if end.Status.Decision != "rejected" || v == nil || v.Status != metav1.ConditionFalse || v.Reason != ReasonDecisionRevoked || end.Status.VerificationStatus != api.VerificationStatusFailed {
					t.Fatal("rejection missing")
				}
				reconcile()
				again := getP()
				if !equality.Semantic.DeepEqual(end.Spec, again.Spec) {
					t.Fatal("non-idempotent")
				}
				end = again
			}
		})
	}
}
