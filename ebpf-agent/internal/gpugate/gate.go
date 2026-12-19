// Package gpugate checks a short-lived assignment statement from the external
// verifier. Only the verifier can authenticate the platform and issue this statement.
package gpugate

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	kjson "sigs.k8s.io/json"
)

const Domain = "RuntimeGuard/GPU/assignment/v1\x00"

type Envelope struct {
	Body      json.RawMessage
	Signature string
}
type Statement struct {
	Session, Boot, Container, Name, Binding, Decision, Policy, Evidence, KeyName, Challenge string
	PID                                                                                     int64
	Issued, Expires                                                                         int64
	Leaf                                                                                    policy.VerifiedLeaf
	OwnerVerdict                                                                            *OwnerVerdict `json:"OwnerVerdict,omitempty"`
}
type Local struct {
	Challenge, Recipient                                                                  string
	Session, Boot, Container, Name, Binding, Decision, Policy, Node, UID, Cgroup, KeyName string
	PID, Generation                                                                       int64
	LeafID                                                                                uint64
}
type Check func() (Local, error)
type Maps interface {
	ApplyPlan(*policy.Plan) error
	CheckGPUPlan(*policy.Plan) error
}

var sha = regexp.MustCompile("^[0-9a-f]{64}$")

func Parse(raw []byte, key ed25519.PublicKey, now time.Time) (Statement, error) {
	var e Envelope
	var x Statement
	bad := errors.New("invalid or expired signed GPU assignment")
	if len(raw) > 16384 || len(key) != ed25519.PublicKeySize {
		return x, bad
	}
	if issues, err := kjson.UnmarshalStrict(raw, &e); err != nil || len(issues) > 0 {
		return x, bad
	}
	sig, err := hex.DecodeString(e.Signature)
	if err != nil || !ed25519.Verify(key, append([]byte(Domain), e.Body...), sig) {
		return x, bad
	}
	if issues, err := kjson.UnmarshalStrict(e.Body, &x); err != nil || len(issues) > 0 {
		return Statement{}, bad
	}
	if x.Session == "" || x.Boot == "" || x.Name == "" || x.PID <= 0 || !sha.MatchString(x.Container) || !sha.MatchString(x.Binding) || !sha.MatchString(x.Decision) || !sha.MatchString(x.Policy) || !sha.MatchString(x.Evidence) || !sha.MatchString(x.Challenge) || x.KeyName == "" ||
		x.Issued <= 0 || x.Issued > now.Unix() || x.Expires <= now.Unix() || x.Expires-x.Issued > 15 ||
		!x.Leaf.IssuedAt.IsZero() || !x.Leaf.ExpiresAt.IsZero() {
		return Statement{}, bad
	}
	x.Leaf.IssuedAt = time.Unix(x.Issued, 0).UTC()
	x.Leaf.ExpiresAt = time.Unix(x.Expires, 0).UTC()
	return x, nil
}
func (x Statement) expected() Local {
	l := x.Leaf
	local := Local{Session: x.Session, Boot: x.Boot, Container: x.Container, Name: x.Name, Binding: x.Binding, Decision: x.Decision, Policy: x.Policy, Node: l.Node, UID: l.UID, Cgroup: strconv.FormatUint(l.Cgroup, 10), KeyName: x.KeyName, PID: x.PID, Generation: l.Generation, LeafID: l.Cgroup}
	if v := x.OwnerVerdict; v != nil {
		local.Challenge, local.Recipient = x.Challenge, v.Recipient
	}
	return local
}

// Apply runs under the agent tracker lock. The caller must revoke on ANY
// failure, including failure of a map readback or a second identity check.
func Apply(m Maps, p *api.RuntimeSecurityPolicy, r trustverify.Result, ids []uint64, raw []byte, key ed25519.PublicKey, current Check) (uint64, error) {
	if p == nil {
		return 0, errors.New("GPU policy unavailable")
	}
	p.Status.Attestation = nil
	x, err := Parse(raw, key, time.Now())
	if err != nil {
		return 0, err
	}
	if x.Decision != r.DecisionHash || x.Policy != r.PolicyHash || !slices.Contains(ids, x.Leaf.Cgroup) || current == nil || m == nil {
		return 0, errors.New("unrelated GPU assignment")
	}
	same := func() bool {
		live, e := current()
		return e == nil && live == x.expected() && time.Now().Before(x.Leaf.ExpiresAt)
	}
	if !same() {
		return 0, errors.New("unconfirmed GPU leaf or TPM pin")
	}
	plan, err := policy.BuildGPUPlan(x.Leaf.Cgroup, p, 1, r, x.Leaf)
	if err != nil {
		return 0, err
	}
	status, err := assessOwner(p, r, raw, x, time.Now())
	if err != nil {
		return 0, err
	}
	if status != nil {
		if !status.Allowed {
			p.Status.Attestation = status
			return 0, errors.New(status.Reason)
		}
		x.Leaf.ExpiresAt = time.Unix(status.ValidUntil, 0).UTC()
		if !same() {
			return 0, errors.New("owner grant expired or leaf changed")
		}
	}
	if err = m.ApplyPlan(plan); err != nil {
		return 0, err
	}
	if err = m.CheckGPUPlan(plan); err != nil {
		return 0, err
	}
	if !same() || !r.MatchesVerifiedPolicy(p) {
		return 0, errors.New("GPU identity or policy changed during update")
	}
	p.Status.Attestation = status
	return plan.CgroupID, nil
}
