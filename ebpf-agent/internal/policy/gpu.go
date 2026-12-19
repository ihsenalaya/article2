package policy

import (
	"fmt"
	"time"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

func isBoundGPU(p *api.RuntimeSecurityPolicy) bool {
	return p.Spec.OwnerRequirements != nil || p.Spec.Derivation.DerivationVersion == token.GPUOwnerProfile || p.Spec.Binding.GPUIdentity != "" || p.Spec.Binding.GPUAssignmentHash != "" || p.Spec.Derivation.DerivationVersion == token.GPUProfile
}

// VerifiedLeaf must come from an external attestation and allocation verifier.
// Never populate it by copying the policy, Pod annotations or device visibility.
type VerifiedLeaf struct {
	Node, UID, GPU, AssignmentSHA256, ImageDigest, ModelDigest, PodSpecHash, RuntimeClass string
	Cgroup                                                                                uint64
	Generation                                                                            int64
	IssuedAt, ExpiresAt                                                                   time.Time
}

// PolicyVerification is implemented by trustverify.Result after D/P verification.
type PolicyVerification interface {
	MatchesVerifiedPolicy(*api.RuntimeSecurityPolicy) bool
}

// BuildGPUPlan translates only the application leaf. The generic Pod-wide
// reconciler has no trusted assignment source and cannot call this path.
// No verification of vendor evidence or live map installation happens here.
func BuildGPUPlan(cgroupID uint64, p *api.RuntimeSecurityPolicy, mode uint8, r PolicyVerification, leaf VerifiedLeaf) (*Plan, error) {
	profile := token.GPUProfile
	if p != nil && p.Spec.OwnerRequirements != nil {
		profile = token.GPUOwnerProfile
	}
	if p == nil || !isBoundGPU(p) || mode != 1 || p.Spec.EnforcementMode != "enforce" || p.DeletionTimestamp != nil ||
		p.Spec.Derivation.DerivationVersion != profile || r == nil {
		return nil, fmt.Errorf("unverified NVIDIA policy")
	}
	now := time.Now()
	if leaf.IssuedAt.After(now) || now.Sub(leaf.IssuedAt) > 15*time.Second || !now.Before(leaf.ExpiresAt) ||
		cgroupID == 0 || leaf.Cgroup != cgroupID || leaf.Generation <= 0 || p.Generation != leaf.Generation {
		return nil, fmt.Errorf("stale or unrelated GPU leaf")
	}
	b := p.Spec.Binding
	if b.PodUID != leaf.UID || b.NodeIdentity != leaf.Node || b.PodSpecHash != leaf.PodSpecHash ||
		b.RuntimeClass != "nvidia" || b.RuntimeClass != leaf.RuntimeClass || b.ImageDigest != leaf.ImageDigest ||
		b.ModelDigest != leaf.ModelDigest || b.GPUIdentity == "" || b.GPUIdentity != leaf.GPU ||
		b.GPUAssignmentHash == "" || b.GPUAssignmentHash != leaf.AssignmentSHA256 ||
		!r.MatchesVerifiedPolicy(p) {
		return nil, fmt.Errorf("GPU policy or allocation drift")
	}
	plan, skipped, err := buildPlan(cgroupID, p, mode)
	if err != nil || len(skipped) != 0 || plan.Config.DeviceDefaultAllow || !p.Spec.DeviceAccess.RequireConfidentialGPU || p.Spec.DeviceAccess.Vendor != "nvidia" {
		return nil, fmt.Errorf("unsupported GPU plan")
	}
	return plan, nil
}

// RequiresGPUAssignment selects the dedicated path even for partially altered profiles.
func RequiresGPUAssignment(p *api.RuntimeSecurityPolicy) bool {
	return p != nil && (isBoundGPU(p) || p.Spec.DeviceAccess.RequireConfidentialGPU)
}
