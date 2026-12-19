package controller

import (
	"context"
	"encoding/json"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	token "github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Only the isolated E10 operator can opt into this behavior. The worker must
// independently authenticate D at each reconciliation. Never use a legacy
// worker in this namespace. A revoked decision can only yield rejection.
// Keep the original P as the object being retired, never mint a grant here.
func (r *AIPlacementDecisionReconciler) retiringGPU(ctx context.Context, d *upstream.AIPlacementDecision, p *api.RuntimeSecurityPolicy) bool {
	if !r.E10StrictRetirement || d.Namespace != "rg-h0" || d.Name != p.Name || d.Namespace != p.Namespace || d.UID == "" || d.DeletionTimestamp != nil || p.DeletionTimestamp != nil ||
		d.Status.Decision != "revoked" || p.UID == "" || p.Generation <= 0 || p.Status.ObservedGeneration != p.Generation || p.Spec.EnforcementMode != "enforce" || (p.Spec.Derivation.DerivationVersion != token.GPUProfile && p.Spec.Derivation.DerivationVersion != token.GPUOwnerProfile) {
		return false
	}
	o := metav1.GetControllerOf(p)
	if o == nil || o.UID != d.UID || o.Kind != "AIPlacementDecision" || o.Name != d.Name || o.APIVersion != upstream.GroupVersion.String() {
		return false
	}
	v := meta.FindStatusCondition(p.Status.Conditions, "Verified")
	if v == nil {
		return false
	}
	active := p.Status.Decision == "active" && p.Status.VerificationStatus == api.VerificationStatusVerified && v.Status == metav1.ConditionTrue && v.Reason == ReasonVerified
	retired := p.Status.Decision == "rejected" && p.Status.VerificationStatus == api.VerificationStatusFailed && v.Status == metav1.ConditionFalse && v.Reason == ReasonDecisionRevoked
	if !active && !retired {
		return false
	}
	tok, err := token.Decode(d.Annotations[token.AnnotationKey])
	if err != nil || tok.Payload.GPUAccessRequest == nil {
		return false
	}
	pub, err := r.loadTrustAnchor(ctx)
	if err != nil || token.Verify(pub, tok) != nil {
		return false
	}
	// Read the original anti-replay entry. Never advance or recreate it on withdrawal.
	var ledger corev1.ConfigMap
	if r.liveReader().Get(ctx, types.NamespacedName{Namespace: r.TrustAnchorNamespace, Name: DecisionLedgerConfigMapName}, &ledger) != nil {
		return false
	}
	var row decisionLedgerEntry
	a := tok.Payload
	if json.Unmarshal([]byte(ledger.Data[decisionLedgerKey(a.DecisionID)]), &row) != nil ||
		row.SourceUID != string(d.UID) || row.SourceName != d.Name || row.SourceNamespace != d.Namespace ||
		row.DecisionID != a.DecisionID || row.DecisionEpoch != a.DecisionEpoch || row.DecisionVersion != a.DecisionVersion || row.DecisionNonce != a.DecisionNonce {
		return false
	}
	expected, err := r.derivePolicySpec(d, verifiedToken(tok))
	if err != nil || !equality.Semantic.DeepEqual(p.Spec, expected) {
		return false
	}
	if a.OwnerRequirements != nil {
		return row.OwnerProfile == a.OwnerRequirements.Profile && row.OwnerDecisionHash == expected.Derivation.DecisionHash
	}
	return !r.RequireOwner && row.OwnerProfile == "" && row.OwnerDecisionHash == ""
}
