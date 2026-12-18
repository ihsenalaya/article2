// Package e10 signs a separate, tightly scoped broker challenge. The original
// RuntimeGuard T and its native evidence chain never change.
package e10

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	"math/big"
	"time"
)

type Enrollment struct {
	Session   tr.Session `json:"session"`
	Binding   string     `json:"binding"`
	Challenge string     `json:"challenge"`
	Evidence  string     `json:"evidence"`
}
type Request struct {
	Session  string `json:"session"`
	Nonce    string `json:"nonce"`
	Box      string `json:"box_digest"`
	Lot      int64  `json:"lot"`
	Sequence int64  `json:"sequence"`
	Arm      string `json:"arm"`
}

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (en Enrollment) Validate() error {
	challenge, e := en.Session.Challenge()
	if e != nil || hex.EncodeToString(challenge) != en.Challenge || !tr.HashString(en.Binding) || !tr.HashString(en.Evidence) {
		return errors.New("enrollment integrity")
	}
	return nil
}
func (en Enrollment) Message(q Request, raw []byte, seq int64) ([]byte, error) {
	if err := en.Validate(); err != nil {
		return nil, err
	}
	if q.Session != en.Session.ID || q.Arm != "guard" || q.Lot < 1 || q.Lot > 10 || q.Sequence < 1 || q.Sequence > 10 || seq <= 0 || !tr.HashString(q.Box) || !tr.HashString(q.Nonce) || q.Nonce == en.Challenge || q.Nonce == en.Session.Nonce {
		return nil, errors.New("key request scope")
	}
	// Restrict the wire profile to ASCII. Sorted map keys match the independent
	// verifier's canonical JSON. No user text or floating-point values enter it.
	v := map[string]any{"domain": "RuntimeGuard/E10/key-request/v1", "session": en.Session, "challenge": en.Challenge, "binding": en.Binding, "evidence_commitment": en.Evidence, "request": q, "native_sequence": seq, "native_sha256": Hash(raw)}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err = d.Decode(&obj); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err = enc.Encode(obj); err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(buf.Bytes(), []byte{10})
	for _, x := range b {
		if x > 126 || x < 32 {
			return nil, errors.New("non-ASCII enrollment field")
		}
	}
	return b, nil
}

// SignRequest never accepts a caller-selected digest. The key must already be
// open under the controller's PCR, key Name and leaf pin. A violation must
// remain reportable so the external verifier can reject the key request.
func SignRequest(signer *tr.Signer, en Enrollment, q Request, raw []byte, now time.Time) ([]byte, error) {
	var t api.RuntimePlacementEvidence
	if len(raw) == 0 || len(raw) > 1048576 || json.Unmarshal(raw, &t) != nil {
		return nil, errors.New("bad report")
	}
	p := evidence.PayloadFromObject(&t)
	expected, err := signer.Bind(p)
	s := en.Session
	if err != nil || expected != en.Binding || s.Node != p.NodeName || s.UID != p.PodUID || s.Cgroup != p.CgroupID || s.Generation != p.PolicyGeneration || s.Decision != p.DecisionHash || s.Policy != p.PolicyHash {
		return nil, errors.New("signed identity mismatch")
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("key type")
	}
	if err = evidence.VerifyP256(pub, expected, p, evidence.SignatureFromObject(&t)); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	for _, at := range []int64{p.IssuedAt, p.LastHeartbeat, p.LastAuthorizationSyncUnix} {
		if at <= 0 || at > now.Unix() || now.Unix()-at > 15 {
			return nil, errors.New("report age")
		}
	}
	if p.ExpiresAt < now.Unix() || p.EvidenceMode != "real" || p.MonitorEpoch == "" || p.LossUnknown || p.EventsDroppedSinceLastEvidence != 0 || p.Conformance == "incomplete" {
		return nil, errors.New("invalid or incomplete report")
	}
	msg, err := en.Message(q, raw, p.EvidenceSequence)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(msg)
	fixed, err := signer.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("TPM companion: %w", err)
	}
	if len(fixed) != 64 {
		return nil, errors.New("signature size")
	}
	// Only the companion uses DER. Native evidence stays in fixed low-S format.
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(fixed[:32]), new(big.Int).SetBytes(fixed[32:])})
	if err != nil || !ecdsa.VerifyASN1(pub, h[:], der) {
		return nil, errors.New("companion encoding")
	}
	return der, nil
}
