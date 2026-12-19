package gpugate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

// Component describes the verifier's assessment of the PRESENTED family.
// Issued is the proof time in seconds, not the renewal time of this permit.
// A missing family has no digest, reference or timestamp.
type Component struct {
	State           string
	EvidenceSHA256  string `json:"EvidenceSHA256,omitempty"`
	ReferenceSHA256 string `json:"ReferenceSHA256,omitempty"`
	Issued          int64  `json:"Issued,omitempty"`
}

type OwnerVerdict struct {
	VM, GPU   Component
	Recipient string
}

func (c Component) assess(name string, issued, now, maxAge int64) (api.ComponentStatus, string, error) {
	out := api.ComponentStatus{State: c.State}
	bad := errors.New("inconsistent signed component assessment")
	switch c.State {
	case "valid":
		if c.Issued <= 0 || c.Issued > issued || !sha.MatchString(c.EvidenceSHA256) || !sha.MatchString(c.ReferenceSHA256) {
			return out, "", bad
		}
		out.EvidenceSHA256 = c.EvidenceSHA256
		out.ReferenceSHA256 = c.ReferenceSHA256
		if now-c.Issued >= maxAge {
			out.State = "expired"
			return out, name + "Expired", nil
		}
		return out, "", nil
	case "absent", "invalid", "expired", "acquisition_error":
		if c.EvidenceSHA256 != "" || c.ReferenceSHA256 != "" || c.Issued != 0 {
			return out, "", bad
		}
		suffix := map[string]string{"absent": "ProofMissing", "expired": "Expired", "invalid": "Invalid", "acquisition_error": "AcquisitionError"}
		return out, name + suffix[c.State], nil
	default:
		return out, "", bad
	}
}

// assessOwner runs only after Verify has reconstructed P, Parse has verified
// the signed statement, and the live leaf has matched. Neither signed facts
// nor a previously published status replace the comparison in this agent.
func assessOwner(p *api.RuntimeSecurityPolicy, r trustverify.Result, raw []byte, x Statement, now time.Time) (*api.AttestationStatus, error) {
	q := p.Spec.OwnerRequirements
	v := x.OwnerVerdict
	if q == nil && v == nil && p.Spec.Derivation.DerivationVersion == token.GPUProfile {
		return nil, nil
	}
	if q == nil || v == nil || p.Spec.Derivation.DerivationVersion != token.GPUOwnerProfile ||
		!q.RequireVM || !q.RequireGPU || q.MaxAgeSeconds < 1 || q.MaxAgeSeconds > 50 || !sha.MatchString(v.Recipient) ||
		r.ExpiresAt <= now.Unix() {
		return nil, errors.New("missing or unsupported signed owner context")
	}
	switch q.Profile {
	case token.OwnerProfileControl:
		if q.VMPCRSHA256 != "" || q.GPUUEIDSHA256 != "" {
			return nil, errors.New("unexpected control references")
		}
	case token.OwnerProfileEnriched:
		if !sha.MatchString(q.VMPCRSHA256) || !sha.MatchString(q.GPUUEIDSHA256) {
			return nil, errors.New("missing owner references")
		}
	default:
		return nil, errors.New("unknown owner profile")
	}
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	hash := sha256.Sum256(e.Body)
	age := int64(q.MaxAgeSeconds)
	vm, vmErr, err := v.VM.assess("VM", x.Issued, now.Unix(), age)
	if err != nil {
		return nil, err
	}
	gpu, gpuErr, err := v.GPU.assess("GPU", x.Issued, now.Unix(), age)
	if err != nil {
		return nil, err
	}
	valid := vmErr == "" && gpuErr == ""
	reason := "Approved"
	switch {
	case vmErr != "":
		reason = vmErr
	case gpuErr != "":
		reason = gpuErr
	case q.Profile == token.OwnerProfileEnriched && vm.ReferenceSHA256 != q.VMPCRSHA256:
		reason = "VMReferenceMismatch"
	case q.Profile == token.OwnerProfileEnriched && gpu.ReferenceSHA256 != q.GPUUEIDSHA256:
		reason = "GPUReferenceMismatch"
	}
	until := min(x.Expires, r.ExpiresAt)
	for _, c := range []Component{v.VM, v.GPU} {
		if c.State == "valid" {
			until = min(until, c.Issued+age)
		}
	}
	return &api.AttestationStatus{VM: vm, GPU: gpu, VerdictSHA256: hex.EncodeToString(hash[:]), Session: x.Session,
		DecisionHash: x.Decision, PolicyHash: x.Policy, Generation: x.Leaf.Generation,
		ValidUntil: until, Allowed: valid && reason == "Approved", Valid: valid, Reason: reason,
		ContainerID: x.Container, PodUID: x.Leaf.UID, CgroupID: x.expected().Cgroup, ChallengeSHA256: x.Challenge}, nil
}
