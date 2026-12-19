/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"crypto/ed25519"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	platformcrypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	placementtoken "github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

// AIPlacementDecisionReconciler reads article 1's AIPlacementDecision
// objects, verifies the Ed25519-signed placement token carried in their
// annotation against a trusted public key, and generates the corresponding
// RuntimeSecurityPolicy (article 2's enforcement contract for the node eBPF
// agent). It never writes to the AIPlacementDecision itself: article 2 does
// not own that CRD (see internal/upstream package doc).
type AIPlacementDecisionReconciler struct {
	client.Client
	// APIReader bypasses informer lag for the shared ledger and status
	// conflict retries. Clients without a cache can leave it nil.
	APIReader           client.Reader
	E10StrictRetirement bool

	// TrustAnchorNamespace/Name/Key locate the ConfigMap holding the
	// scheduler's Ed25519 public key (hex), per the DESIGN.md decision to
	// publish it as a plain ConfigMap rather than sharing article 1's
	// private-key Secret.
	TrustAnchorNamespace     string
	TrustAnchorConfigMapName string
	TrustAnchorConfigMapKey  string

	// AgentImageDigest is the pinned digest (repo@sha256:...) of the eBPF
	// agent DaemonSet image this Operator expects to be running (Janus-style
	// agent integrity requirement). Required — the reconciler refuses to
	// generate policies until it is set, rather than silently omitting the
	// integrity binding. Wired to a real value once Phase 4 builds the agent
	// image; see EXPERIMENTS_LOG.md.
	AgentImageDigest string

	// RequireOwner restricts this operator to the OPA-bound GPU profiles.
	RequireOwner bool
}

const (
	// ReasonMissingToken is used when the decision carries no placement token annotation.
	ReasonMissingToken = "MissingPlacementToken"
	// ReasonInvalidToken is used when the placement token fails verification.
	ReasonInvalidToken = "InvalidPlacementToken"
	// ReasonReplayDetected is used when a signed decision reuses monotonic state.
	ReasonReplayDetected = "ReplayDetected"
	// ReasonLedgerUnavailable denotes a storage failure, not a replay verdict.
	ReasonLedgerUnavailable = "DecisionLedgerUnavailable"
	// ReasonRollbackDetected is used when a signed decision regresses epoch/version state.
	ReasonRollbackDetected = "RollbackDetected"
	// ReasonDecisionRevoked is used when the upstream decision is explicitly revoked.
	ReasonDecisionRevoked = "DecisionRevoked"
	// ReasonUpstreamNotAllow is used when article 1 has not (yet, or ever) allowed this placement.
	ReasonUpstreamNotAllow = "UpstreamDecisionNotAllow"
	// ReasonTrustAnchorUnavailable is used when the scheduler's public key cannot be loaded.
	ReasonTrustAnchorUnavailable = "TrustAnchorUnavailable"
	// ReasonAgentImageDigestUnset is used when the Operator itself is missing required config.
	ReasonAgentImageDigestUnset = "AgentImageDigestUnset"
	// ReasonVerified marks a successfully verified, active policy.
	ReasonVerified = "Verified"
)

//+kubebuilder:rbac:groups=aiops.imperium.io,resources=aiplacementdecisions,verbs=get;list;watch
//+kubebuilder:rbac:groups=aiops.imperium.io,resources=runtimesecuritypolicies,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=aiops.imperium.io,resources=runtimesecuritypolicies/status,verbs=get;update;patch
//+kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch

func (r *AIPlacementDecisionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := ctrl.LoggerFrom(ctx)

	var decision upstream.AIPlacementDecision
	if err := r.Get(ctx, req.NamespacedName, &decision); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Typed clients do not populate TypeMeta on Get; set it explicitly so an
	// owner reference to this object carries a correct apiVersion/kind.
	decision.TypeMeta = metav1.TypeMeta{
		APIVersion: upstream.GroupVersion.String(),
		Kind:       "AIPlacementDecision",
	}

	if r.AgentImageDigest == "" {
		logger.Error(fmt.Errorf("AgentImageDigest is unset"),
			"refusing to generate RuntimeSecurityPolicy without a pinned agent image digest — Phase 4 must supply one")
		return ctrl.Result{}, nil
	}

	verdict, reason, verified, conditionReason := r.evaluate(ctx, &decision)

	policy := &aiopsv1alpha1.RuntimeSecurityPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      decision.Name,
			Namespace: decision.Namespace,
		},
	}

	result, err := controllerutil.CreateOrUpdate(ctx, r.Client, policy, func() error {
		// Inspect ownership before SetControllerReference can change it.
		if verdict == verdictRejected && conditionReason == ReasonDecisionRevoked && r.retiringGPU(ctx, &decision, policy) {
			return nil // The rejected status update below is still mandatory.
		}
		if err := controllerutil.SetControllerReference(&decision, policy, r.Scheme()); err != nil {
			return fmt.Errorf("set owner reference: %w", err)
		}

		spec, err := r.derivePolicySpec(&decision, verified)
		if err != nil {
			return err
		}
		policy.Spec = spec
		return nil
	})
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("create or update RuntimeSecurityPolicy: %w", err)
	}
	if result != controllerutil.OperationResultNone {
		logger.Info("reconciled RuntimeSecurityPolicy", "name", policy.Name, "namespace", policy.Namespace, "result", result)
	}

	// CreateOrUpdate already contains the server's write response. Reading
	// from an informer here can still return NotFound or the old spec.
	// If another writer reported agent status first, merge on a fresh copy.
	// A different policy needs a complete reconciliation and new verdict.
	refresh := false
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if refresh {
			var source upstream.AIPlacementDecision
			if err := r.liveReader().Get(ctx, req.NamespacedName, &source); err != nil {
				return err
			}
			if source.UID != decision.UID || source.ResourceVersion != decision.ResourceVersion {
				return fmt.Errorf("decision changed while recording verification, reconcile again")
			}
			next := &aiopsv1alpha1.RuntimeSecurityPolicy{}
			if err := r.liveReader().Get(ctx, req.NamespacedName, next); err != nil {
				return err
			}
			if next.UID != policy.UID || next.Generation != policy.Generation ||
				!metav1.IsControlledBy(next, &decision) || !equality.Semantic.DeepEqual(next.Spec, policy.Spec) {
				return fmt.Errorf("policy changed while recording verification, reconcile again")
			}
			policy = next
		}
		refresh = true
		before := policy.Status.DeepCopy()
		if a := policy.Status.Attestation; a != nil && (verdict != verdictActive || policy.Spec.OwnerRequirements == nil ||
			a.Generation != policy.Generation || a.PodUID != policy.Spec.Binding.PodUID ||
			a.DecisionHash != policy.Spec.Derivation.DecisionHash || a.PolicyHash != policy.Spec.Derivation.PolicyHash) {
			policy.Status.Attestation = nil
		}
		switch verdict {
		case verdictActive:
			policy.Status.Decision = "active"
			policy.Status.RejectionReason = ""
			policy.Status.VerificationStatus = aiopsv1alpha1.VerificationStatusVerified
			meta.SetStatusCondition(&policy.Status.Conditions, metav1.Condition{
				ObservedGeneration: policy.Generation,
				Type:               "Verified",
				Status:             metav1.ConditionTrue,
				Reason:             ReasonVerified,
				Message:            "placement token verified against trust anchor",
			})
		case verdictPending:
			policy.Status.Decision = "pending"
			policy.Status.RejectionReason = reason
			policy.Status.VerificationStatus = aiopsv1alpha1.VerificationStatusUnavailable
			meta.SetStatusCondition(&policy.Status.Conditions, metav1.Condition{
				ObservedGeneration: policy.Generation,
				Type:               "Verified",
				Status:             metav1.ConditionUnknown,
				Reason:             ReasonUpstreamNotAllow,
				Message:            reason,
			})
		default: // verdictRejected
			policy.Status.Decision = "rejected"
			policy.Status.RejectionReason = reason
			policy.Status.VerificationStatus = aiopsv1alpha1.VerificationStatusFailed
			if conditionReason == "" {
				conditionReason = ReasonInvalidToken
			}
			meta.SetStatusCondition(&policy.Status.Conditions, metav1.Condition{
				ObservedGeneration: policy.Generation,
				Type:               "Verified",
				Status:             metav1.ConditionFalse,
				Reason:             conditionReason,
				Message:            reason,
			})
		}
		acknowledgeSchema(policy)
		if equality.Semantic.DeepEqual(before, &policy.Status) {
			return nil
		}
		// Update may mutate its argument even on a conflict. Preserve the
		// originally verified UID, generation and spec for the retry guard.
		return r.Status().Update(ctx, policy.DeepCopy())
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("update RuntimeSecurityPolicy status: %w", err)
	}

	if conditionReason == ReasonLedgerUnavailable {
		// Fail closed first, then let the work queue retry with backoff.
		return ctrl.Result{}, fmt.Errorf("reserve decision: %s", reason)
	}
	return ctrl.Result{}, nil
}

type verdict int

const (
	verdictRejected verdict = iota
	verdictPending
	verdictActive
)

// evaluate verifies the placement token annotation against the trust anchor
// and returns the resulting verdict, a human-readable reason (empty on
// success), and the binding fields to copy into the RuntimeSecurityPolicy
// spec (nil unless verification succeeded).
func (r *AIPlacementDecisionReconciler) evaluate(ctx context.Context, decision *upstream.AIPlacementDecision) (verdict, string, *verifiedDecision, string) {
	if decision.Status.Decision == "" {
		return verdictPending, "upstream AIPlacementDecision has not reached a decision yet", nil, ReasonUpstreamNotAllow
	}
	if decision.Status.Decision == "revoked" {
		return verdictRejected, "upstream AIPlacementDecision is revoked", nil, ReasonDecisionRevoked
	}
	if decision.Status.Decision != "allow" {
		return verdictRejected, fmt.Sprintf("upstream AIPlacementDecision status.decision=%q", decision.Status.Decision), nil, ReasonUpstreamNotAllow
	}

	raw, ok := decision.Annotations[placementtoken.AnnotationKey]
	if !ok || raw == "" {
		return verdictRejected, "missing " + placementtoken.AnnotationKey + " annotation", nil, ReasonMissingToken
	}

	tok, err := placementtoken.Decode(raw)
	if err != nil {
		return verdictRejected, fmt.Sprintf("decode placement token: %v", err), nil, ReasonInvalidToken
	}

	pub, err := r.loadTrustAnchor(ctx)
	if err != nil {
		return verdictRejected, fmt.Sprintf("load trust anchor public key: %v", err), nil, ReasonTrustAnchorUnavailable
	}

	if err := placementtoken.Verify(pub, tok); err != nil {
		return verdictRejected, fmt.Sprintf("verify placement token: %v", err), nil, ReasonInvalidToken
	}

	if r.RequireOwner && tok.Payload.OwnerRequirements == nil {
		return verdictRejected, "signed owner requirements required", nil, ReasonInvalidToken
	}

	if err := r.reserveDecision(ctx, decision, tok.Payload); err != nil {
		reason := ReasonLedgerUnavailable
		if isRollbackError(err) {
			reason = ReasonRollbackDetected
		} else if isReplayError(err) {
			reason = ReasonReplayDetected
		}
		return verdictRejected, err.Error(), nil, reason
	}

	return verdictActive, "", verifiedToken(tok), ReasonVerified
}

func verifiedToken(tok placementtoken.Token) *verifiedDecision {
	return &verifiedDecision{
		Token: tok,
		Binding: aiopsv1alpha1.PlacementBinding{
			DecisionID:      tok.Payload.DecisionID,
			DecisionVersion: tok.Payload.DecisionVersion,
			DecisionEpoch:   tok.Payload.DecisionEpoch,
			DecisionNonce:   tok.Payload.DecisionNonce,
			PodUID:          tok.Payload.PodUID,
			PodSpecHash:     tok.Payload.PodSpecHash,
			ImageDigest:     tok.Payload.ImageDigest,
			ModelDigest:     tok.Payload.ModelDigest,
			NodeIdentity:    tok.Payload.NodeIdentity,
			RuntimeClass:    tok.Payload.RuntimeClass,
		},
	}
}

// loadTrustAnchor reads the scheduler's Ed25519 public key from the
// configured ConfigMap on every reconcile (rather than caching it at
// startup) so key rotation does not require an Operator restart.
func (r *AIPlacementDecisionReconciler) loadTrustAnchor(ctx context.Context) (ed25519.PublicKey, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Namespace: r.TrustAnchorNamespace, Name: r.TrustAnchorConfigMapName}
	if err := r.Get(ctx, key, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("trust anchor configmap %s/%s not found", key.Namespace, key.Name)
		}
		return nil, err
	}
	hexKey, ok := cm.Data[r.TrustAnchorConfigMapKey]
	if !ok || hexKey == "" {
		return nil, fmt.Errorf("configmap %s/%s missing key %q", key.Namespace, key.Name, r.TrustAnchorConfigMapKey)
	}
	return platformcrypto.PubKeyFromHex(hexKey)
}

func (r *AIPlacementDecisionReconciler) liveReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (r *AIPlacementDecisionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.APIReader = mgr.GetAPIReader()
	return ctrl.NewControllerManagedBy(mgr).
		For(&upstream.AIPlacementDecision{}).
		Complete(r)
}
