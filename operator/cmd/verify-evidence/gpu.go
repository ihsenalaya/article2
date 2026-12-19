package main

import (
	"encoding/json"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

// A copied derivation label is insufficient. Re-hash the actual policy fields
// and compare with T. The independent D and assignment checks remain necessary.
func checkGPUReference(p *api.RuntimeSecurityPolicy, signedHash string, p256 bool) (bool, bool) {
	s := p.Spec
	version := s.Derivation.DerivationVersion
	if version != token.GPUProfile && version != token.GPUOwnerProfile && s.OwnerRequirements == nil &&
		s.Binding.GPUIdentity == "" && s.Binding.GPUAssignmentHash == "" {
		return false, false
	}
	if o := s.OwnerRequirements; o != nil {
		if version != token.GPUOwnerProfile || token.OwnerRequirements(*o).Validate() != nil ||
			s.Derivation.EvidenceHash != s.Binding.GPUAssignmentHash || s.EnforcementMode != "enforce" ||
			!digestPattern.MatchString(s.Derivation.UpstreamPolicyHash) {
			return true, false
		}
	} else if version != token.GPUProfile {
		return true, false
	}
	if !p256 || s.Binding.GPUIdentity == "" ||
		!digestPattern.MatchString(s.Binding.GPUAssignmentHash) || s.Binding.RuntimeClass != "nvidia" ||
		s.DeviceAccess.DefaultAction != "deny" || !s.DeviceAccess.RequireConfidentialGPU || s.DeviceAccess.Vendor != "nvidia" {
		return true, false
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return true, false
	}
	var material map[string]json.RawMessage
	if json.Unmarshal(raw, &material) != nil {
		return true, false
	}
	delete(material, "derivation")
	actual, err := platform.CanonicalSHA256Hex(material)
	return true, err == nil && signedHash == actual
}
