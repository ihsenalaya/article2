// Package tpmtrust implements a SHA-256 PCR policy for a non-duplicable T key.
// It has no default endorsement keys and makes no cloud trust decisions.
package tpmtrust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	t "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
)

// Versioned lab profile. The approved composite is SHA256(PCR0||2||4||7).
// Never learn the approved digest from the machine being evaluated.
func Selection() t.TPMLPCRSelection {
	return t.TPMLPCRSelection{PCRSelections: []t.TPMSPCRSelection{{Hash: t.TPMAlgSHA256, PCRSelect: t.PCClientCompatible.PCRs(0, 2, 4, 7)}}}
}

func PCRPolicy(composite []byte) ([]byte, error) {
	if len(composite) != sha256.Size {
		return nil, errors.New("expected SHA256 PCR composite")
	}
	c, err := t.NewPolicyCalculator(t.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}
	p := t.PolicyPCR{Pcrs: Selection(), PcrDigest: t.TPM2BDigest{Buffer: composite}}
	if err = p.Update(c); err != nil {
		return nil, err
	}
	return c.Hash().Digest, nil
}

func KeyTemplate(composite []byte) (t.TPMTPublic, error) {
	policy, err := PCRPolicy(composite)
	if err != nil {
		return t.TPMTPublic{}, err
	}
	return t.TPMTPublic{Type: t.TPMAlgECC, NameAlg: t.TPMAlgSHA256,
		ObjectAttributes: t.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, SignEncrypt: true},
		AuthPolicy:       t.TPM2BDigest{Buffer: policy},
		Parameters: t.NewTPMUPublicParms(t.TPMAlgECC, &t.TPMSECCParms{
			Scheme:  t.TPMTECCScheme{Scheme: t.TPMAlgECDSA, Details: t.NewTPMUAsymScheme(t.TPMAlgECDSA, &t.TPMSSigSchemeECDSA{HashAlg: t.TPMAlgSHA256})},
			CurveID: t.TPMECCNistP256,
		})}, nil
}

func CheckKey(area *t.TPMTPublic, composite []byte) (*ecdsa.PublicKey, error) {
	template, err := KeyTemplate(composite)
	if err != nil {
		return nil, err
	}
	if area == nil || area.Type != t.TPMAlgECC {
		return nil, errors.New("invalid public area")
	}
	template.Unique = area.Unique
	if !bytes.Equal(t.Marshal(template), t.Marshal(*area)) {
		return nil, errors.New("wrong key attributes, usage, or PCR policy")
	}
	k, err := t.Pub(*area)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("invalid TPM public point")
	}
	return pub, nil
}

// Pin is supplied by the verifier through a protected channel for ONE request.
// Binding is the separately computed digest of the evidence and challenge context.
type Pin struct {
	Challenge                           string `json:"Challenge,omitempty"`
	Recipient                           string `json:"Recipient,omitempty"`
	Handle                              uint32
	KeyName, Composite, Binding         string
	Node, UID, Cgroup, Decision, Policy string
	Generation                          int64
}
type Signer struct {
	mu        sync.Mutex
	dev       transport.TPM
	pin       Pin
	name      t.TPM2BName
	public    *ecdsa.PublicKey
	composite []byte
}

func HashString(s string) bool {
	v, e := hex.DecodeString(s)
	return e == nil && len(v) == 32 && hex.EncodeToString(v) == s
}
func Open(dev transport.TPM, pin Pin) (*Signer, error) {
	if dev == nil || pin.Handle == 0 || !HashString(pin.Binding) || !HashString(pin.Composite) || !HashString(pin.Decision) || !HashString(pin.Policy) || pin.Generation <= 0 || pin.UID == "" || pin.Node == "" || pin.Cgroup == "" || pin.Cgroup == "0" {
		return nil, errors.New("incomplete signing pin")
	}
	r, err := (t.ReadPublic{ObjectHandle: t.TPMHandle(pin.Handle)}).Execute(dev)
	if err != nil {
		return nil, err
	}
	area, err := r.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	name, err := t.ObjectName(area)
	if err != nil || !bytes.Equal(r.Name.Buffer, name.Buffer) || hex.EncodeToString(name.Buffer) != pin.KeyName {
		return nil, errors.New("unexpected TPM object")
	}
	composite, _ := hex.DecodeString(pin.Composite)
	pub, err := CheckKey(area, composite)
	if err != nil {
		return nil, err
	}
	return &Signer{dev: dev, pin: pin, name: *name, public: pub, composite: composite}, nil
}
func (s *Signer) Public() crypto.PublicKey { return s.public }
func (s *Signer) Leaf() string             { return s.pin.Cgroup }
func (s *Signer) Bind(p evidence.Payload) (string, error) {
	c := s.pin
	if p.NodeName != c.Node || p.PodUID != c.UID || p.CgroupID != c.Cgroup || p.DecisionHash != c.Decision || p.PolicyHash != c.Policy || p.PolicyGeneration != c.Generation {
		return "", errors.New("T does not match pinned leaf, D or P")
	}
	return c.Binding, nil
}

// Sign returns fixed-size low-S r||s, not DER. No private scalar enters Go.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("unsupported digest")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, closeSession, err := t.PolicySession(s.dev, t.TPMAlgSHA256, 16)
	if err != nil {
		return nil, err
	}
	defer closeSession()
	_, err = (t.PolicyPCR{PolicySession: auth.Handle(), Pcrs: Selection(), PcrDigest: t.TPM2BDigest{Buffer: s.composite}}).Execute(s.dev)
	if err != nil {
		return nil, fmt.Errorf("PolicyPCR: %w", err)
	}
	resp, err := (t.Sign{KeyHandle: t.AuthHandle{Handle: t.TPMHandle(s.pin.Handle), Name: s.name, Auth: auth},
		Digest: t.TPM2BDigest{Buffer: digest}, InScheme: t.TPMTSigScheme{Scheme: t.TPMAlgNull},
		Validation: t.TPMTTKHashCheck{Tag: t.TPMSTHashCheck, Hierarchy: t.TPMRHNull}}).Execute(s.dev)
	if err != nil {
		return nil, err
	}
	sig, err := resp.Signature.Signature.ECDSA()
	if err != nil || sig.Hash != t.TPMAlgSHA256 {
		return nil, errors.New("wrong TPM scheme")
	}
	r, z := new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer)
	if !ecdsa.Verify(s.public, digest, r, z) {
		return nil, errors.New("wrong TPM signature")
	}
	n := s.public.Params().N
	if z.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		z.Sub(n, z)
	}
	return append(r.FillBytes(make([]byte, 32)), z.FillBytes(make([]byte, 32))...), nil
}
