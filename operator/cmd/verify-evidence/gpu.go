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
	if s.Derivation.DerivationVersion != token.GPUProfile && s.Binding.GPUIdentity == "" && s.Binding.GPUAssignmentHash == "" {
		return false, false
	}
	if !p256 || s.Derivation.DerivationVersion != token.GPUProfile || s.Binding.GPUIdentity == "" ||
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
