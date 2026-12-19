package token

import (
	"fmt"
	"regexp"
)

// GPUOwnerProfile extends the NVIDIA policy hash with the signed owner
// requirements. The baseline and the enriched policy both require fresh,
// authenticated platform evidence. Only the latter pins the measurements.
const (
	GPUOwnerProfile      = "runtime-guard-policy-derivation/nvidia-owner-v1"
	OwnerProfileControl  = "control"
	OwnerProfileEnriched = "enriched"
)

// OwnerRequirements is part of the Ed25519 signing bytes. Keep field order
// stable, including in the API projection (which uses lower camel case).
type OwnerRequirements struct {
	Profile           string `json:"profile"`
	OPADecisionID     string `json:"opa_decision_id"`
	RegoRevision      string `json:"rego_revision"`
	OPAInputSHA256    string `json:"opa_input_sha256"`
	OPAResponseSHA256 string `json:"opa_response_sha256"`
	RequireVM         bool   `json:"require_vm"`
	RequireGPU        bool   `json:"require_gpu"`
	MaxAgeSeconds     int32  `json:"max_age_seconds"`
	VMPCRSHA256       string `json:"vm_pcr_sha256,omitempty"`
	GPUUEIDSHA256     string `json:"gpu_ueid_sha256,omitempty"`
}

var decisionRef = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,128}$`)

func (p Payload) validateOwner() error {
	o := p.OwnerRequirements
	if o == nil {
		return nil
	}
	if p.GPUAccessRequest == nil || p.EvidenceHash != p.GPUAccessRequest.AssignmentSHA256 || !assignmentDigest.MatchString(p.PolicyHash) {
		return fmt.Errorf("owner policy requires NVIDIA assignment binding and policy digest")
	}
	return o.Validate()
}

// Validate checks a complete OPA reference and the selected profile.
// Authentication of the enclosing signed decision is a separate step.
func (o OwnerRequirements) Validate() error {
	if !decisionRef.MatchString(o.OPADecisionID) || !assignmentDigest.MatchString(o.RegoRevision) ||
		!assignmentDigest.MatchString(o.OPAInputSHA256) || !assignmentDigest.MatchString(o.OPAResponseSHA256) {
		return fmt.Errorf("incomplete OPA decision reference")
	}
	if !o.RequireVM || !o.RequireGPU || o.MaxAgeSeconds < 1 || o.MaxAgeSeconds > 50 {
		return fmt.Errorf("owner policy requires fresh VM and GPU attestations")
	}
	switch o.Profile {
	case OwnerProfileControl:
		if o.VMPCRSHA256 != "" || o.GPUUEIDSHA256 != "" {
			return fmt.Errorf("unexpected measurement pin on control profile")
		}
	case OwnerProfileEnriched:
		if !assignmentDigest.MatchString(o.VMPCRSHA256) || !assignmentDigest.MatchString(o.GPUUEIDSHA256) {
			return fmt.Errorf("missing or malformed VM PCR or GPU UEID reference")
		}
	default:
		return fmt.Errorf("unrecognized owner profile")
	}
	return nil
}
