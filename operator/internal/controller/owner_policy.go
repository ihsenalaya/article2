package controller

import (
	"crypto/ed25519"
	"fmt"
	"regexp"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	placementtoken "github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

var pinnedAgent = regexp.MustCompile(`^[^@[:space:]]+@sha256:[a-f0-9]{64}$`)

// DeriveOwnerPolicy is the offline, read-only projection of a verified D into
// a policy spec. No resource is admitted or reserved here. The reconciler
// also checks API status, trust-anchor configuration and the replay ledger.
func DeriveOwnerPolicy(raw string, pub ed25519.PublicKey, agent, namespace, name, pod string) (aiopsv1alpha1.RuntimeSecurityPolicySpec, error) {
	var empty aiopsv1alpha1.RuntimeSecurityPolicySpec
	tok, err := placementtoken.Decode(raw)
	if err != nil {
		return empty, err
	}
	if err := placementtoken.Verify(pub, tok); err != nil {
		return empty, err
	}
	if tok.Payload.OwnerRequirements == nil {
		return empty, fmt.Errorf("missing signed owner requirements")
	}
	if name == "" {
		name = tok.Payload.DecisionID
	}
	if !pinnedAgent.MatchString(agent) || len(validation.IsDNS1123Label(namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(pod)) != 0 || len(validation.IsDNS1123Subdomain(name)) != 0 {
		return empty, fmt.Errorf("pinned agent image, namespace, decision name and Pod name required")
	}
	d := &upstream.AIPlacementDecision{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: upstream.AIPlacementDecisionSpec{
			TargetRef: upstream.ObjectRef{Name: pod, Namespace: namespace},
		},
	}
	r := AIPlacementDecisionReconciler{AgentImageDigest: agent, RequireOwner: true}
	return r.derivePolicySpec(d, verifiedToken(tok))
}
