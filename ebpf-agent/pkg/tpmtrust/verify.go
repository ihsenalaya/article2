package tpmtrust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	t "github.com/google/go-tpm/tpm2"
)

// Session is constructed by the independent verifier. The nonce must come
// from its outstanding challenge ledger. KeyName is the TPM Name of T.
type Session struct {
	ID, Nonce, Decision, Policy, Node, UID, Cgroup    string
	Generation                                        int64
	KeyName, Recipient, GPU, Assignment, Image, Model string
}

type Proof struct {
	Public, Certify, CertSignature, Quote, QuoteSignature []byte
}
type Request struct {
	Lot, Sequence int64
	Nonce         string
}

func hash(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // Only local, fixed structs with primitive fields.
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}

func (s Session) Challenge() ([]byte, error) {
	for _, x := range []string{s.Nonce, s.Decision, s.Policy, s.Recipient, s.Assignment, s.Image, s.Model} {
		if !HashString(x) {
			return nil, errors.New("invalid session hash")
		}
	}
	name, err := hex.DecodeString(s.KeyName)
	if err != nil || len(name) != 34 || name[0] != 0 || name[1] != 11 || s.Generation <= 0 || s.ID == "" || s.Node == "" || s.UID == "" || s.Cgroup == "" || s.Cgroup == "0" || s.GPU == "" {
		return nil, errors.New("incomplete session")
	}
	return hex.DecodeString(hash(struct {
		Domain  string
		Session Session
	}{"RuntimeGuard/session/v1", s}))
}

// Binding covers the exact TPM records and independent platform evidence
// digests. Callers must authenticate CPU/GPU evidence, not just hash it.
func (s Session) Binding(p Proof, cpu, gpu string, q Request) (string, error) {
	if _, err := s.Challenge(); err != nil {
		return "", err
	}
	if !HashString(cpu) || !HashString(gpu) || !HashString(q.Nonce) || q.Nonce == s.Nonce || q.Lot < 1 || q.Lot > 10 || q.Sequence <= 0 {
		return "", errors.New("invalid release request")
	}
	return hash(struct {
		Domain   string
		Session  Session
		TPM      Proof
		CPU, GPU string
		Request  Request
	}{
		"RuntimeGuard/T-binding/v1", s, p, cpu, gpu, q}), nil
}

func checkRecord(ak *rsa.PublicKey, raw, sig, nonce []byte, kind t.TPMST) (*t.TPMSAttest, error) {
	if len(raw) == 0 || len(raw) > 4096 || len(sig) != ak.Size() {
		return nil, errors.New("malformed TPM record")
	}
	digest := sha256.Sum256(raw)
	if err := rsa.VerifyPKCS1v15(ak, crypto.SHA256, digest[:], sig); err != nil {
		return nil, fmt.Errorf("AK signature: %w", err)
	}
	att, err := t.Unmarshal[t.TPMSAttest](raw)
	if err != nil || !bytes.Equal(raw, t.Marshal(*att)) || att.Type != kind || !bytes.Equal(att.ExtraData.Buffer, nonce) || !att.ClockInfo.Safe || len(att.QualifiedSigner.Buffer) == 0 {
		return nil, errors.New("wrong TPM record, type, challenge or clock")
	}
	return att, nil
}

// VerifyTPM accepts only a previously authenticated RSA AK from the CPU
// verifier. It never trusts a key supplied inside the untrusted proof.
// Both AK signatures use RSASSA/SHA256. This is not an SNP/GPU verdict.
func VerifyTPM(ak *rsa.PublicKey, composite []byte, s Session, p Proof) (*ecdsa.PublicKey, error) {
	if ak == nil || ak.N == nil || ak.N.BitLen() < 2048 || ak.E != 65537 {
		return nil, errors.New("missing or unsupported pinned AK")
	}
	nonce, err := s.Challenge()
	if err != nil {
		return nil, err
	}
	c, err := checkRecord(ak, p.Certify, p.CertSignature, nonce, t.TPMSTAttestCertify)
	if err != nil {
		return nil, err
	}
	q, err := checkRecord(ak, p.Quote, p.QuoteSignature, nonce, t.TPMSTAttestQuote)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(c.QualifiedSigner.Buffer, q.QualifiedSigner.Buffer) || c.ClockInfo.ResetCount != q.ClockInfo.ResetCount || c.ClockInfo.RestartCount != q.ClockInfo.RestartCount || c.ClockInfo.Clock > q.ClockInfo.Clock || c.FirmwareVersion != q.FirmwareVersion {
		return nil, errors.New("TPM identity or boot changed")
	}
	quote, err := q.Attested.Quote()
	if err != nil || !bytes.Equal(t.Marshal(quote.PCRSelect), t.Marshal(Selection())) || !bytes.Equal(quote.PCRDigest.Buffer, composite) {
		return nil, errors.New("unapproved PCR bank, selection or measurement")
	}
	cert, err := c.Attested.Certify()
	if err != nil || hex.EncodeToString(cert.Name.Buffer) != s.KeyName || len(p.Public) > 2048 {
		return nil, errors.New("wrong certified key")
	}
	// Validate the name before decoding the public area.
	d := sha256.Sum256(p.Public)
	if !bytes.Equal(cert.Name.Buffer[2:], d[:]) {
		return nil, errors.New("public area does not match certified name")
	}
	area, err := t.Unmarshal[t.TPMTPublic](p.Public)
	if err != nil || !bytes.Equal(t.Marshal(*area), p.Public) {
		return nil, errors.New("invalid TPM public area")
	}
	return CheckKey(area, composite)
}
