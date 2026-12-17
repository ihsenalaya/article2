//go:build linux

package main

// This file is compiled exclusively into the test binary. It cannot grant
// a hardware approval. Both cloud identities and the wrapped key are fixtures.
import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
)

func fingerprint(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func testHash(v any) [32]byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return sha256.Sum256(raw)
}

type labReceipt struct {
	Role, Challenge, Subject, Assignment string
	Issued                               int64
	Approved                             bool
	Certificate, Signature               []byte
}

func (r labReceipt) signingDigest() [32]byte { r.Signature = nil; return testHash(r) }
func (r labReceipt) id() string              { a := testHash(r); return hex.EncodeToString(a[:]) }
func (r labReceipt) verify(roots *x509.CertPool, role, nonce, subject, assignment string, now time.Time) error {
	if roots == nil || r.Role != role || r.Subject != subject || r.Assignment != assignment || r.Challenge != nonce || !r.Approved || r.Issued > now.Unix() || r.Issued < now.Unix()-60 {
		return errors.New("receipt scope or age")
	}
	cert, err := x509.ParseCertificate(r.Certificate)
	if err != nil {
		return err
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, DNSName: role, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return err
	}
	k, ok := cert.PublicKey.(*ecdsa.PublicKey)
	d := r.signingDigest()
	if !ok || !ecdsa.VerifyASN1(k, d[:], r.Signature) {
		return errors.New("receipt signature")
	}
	return nil
}
func issueFixture(role, nonce, subject, assignment string) (labReceipt, *x509.CertPool, error) {
	now := time.Now().UTC()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return labReceipt{}, nil, err
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RuntimeGuard lab only " + role}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if err != nil {
		return labReceipt{}, nil, err
	}
	parent, err := x509.ParseCertificate(der)
	if err != nil {
		return labReceipt{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(parent)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return labReceipt{}, nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{role}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err = x509.CreateCertificate(rand.Reader, leaf, parent, &signer.PublicKey, ca)
	if err != nil {
		return labReceipt{}, nil, err
	}
	r := labReceipt{role, nonce, subject, assignment, now.Unix(), true, der, nil}
	d := r.signingDigest()
	r.Signature, err = ecdsa.SignASN1(rand.Reader, signer, d[:])
	return r, pool, err
}

type ticket struct {
	session       tr.Session
	req           tr.Request
	cpu, gpu      labReceipt
	cpuCA, gpuCA  *x509.CertPool
	ak, recipient *rsa.PublicKey
	composite     []byte
	proof         tr.Proof
	path          string
}

func (k ticket) authorize(ev api.RuntimePlacementEvidence, now time.Time, q tr.Request, pop []byte, nativeValid, nativeAuthorized bool) error {
	if q != k.req {
		return errors.New("request")
	}
	s := k.session
	nonce, err := s.Challenge()
	if err != nil {
		return err
	}
	if err = k.cpu.verify(k.cpuCA, "cpu.invalid", hex.EncodeToString(nonce), fingerprint(x509.MarshalPKCS1PublicKey(k.ak)), s.Node, now); err != nil {
		return errors.New("CPU receipt")
	}
	if err = k.gpu.verify(k.gpuCA, "gpu.invalid", hex.EncodeToString(nonce), s.GPU, s.Assignment, now); err != nil {
		return errors.New("GPU receipt")
	}
	pub, err := tr.VerifyTPM(k.ak, k.composite, s, k.proof)
	if err != nil {
		return errors.New("TPM")
	}
	binding, err := s.Binding(k.proof, k.cpu.id(), k.gpu.id(), q)
	if err != nil {
		return err
	}
	p := evidence.PayloadFromObject(&ev)
	if evidence.VerifyP256(pub, binding, p, evidence.SignatureFromObject(&ev)) != nil {
		return errors.New("T signature")
	}
	if p.NodeName != s.Node || p.PodUID != s.UID || p.CgroupID != s.Cgroup || p.PolicyGeneration != s.Generation || p.DecisionHash != s.Decision || p.PolicyHash != s.Policy || p.EvidenceSequence != q.Sequence {
		return errors.New("T identity")
	}
	if p.IssuedAt > now.Unix() || p.ExpiresAt < now.Unix() || p.IssuedAt < now.Unix()-15 || p.LastHeartbeat > now.Unix() || p.LastHeartbeat < now.Unix()-15 {
		return errors.New("T freshness")
	}
	if p.LossUnknown || p.EventsDroppedSinceLastEvidence != 0 || p.Conformance == "incomplete" {
		return errors.New("T incomplete")
	}
	if p.Conformance != "conform" || p.AuthorizationState != "authorized" || !nativeValid || !nativeAuthorized {
		return errors.New("T verdict")
	}
	if s.Recipient != fingerprint(x509.MarshalPKCS1PublicKey(k.recipient)) {
		return errors.New("recipient")
	}
	d := testHash([]string{"RG/lab/recipient/v1", binding})
	if err = rsa.VerifyPSS(k.recipient, crypto.SHA256, d[:], pop, nil); err != nil {
		return errors.New("possession")
	}
	return nil
}

// Exactly one outstanding test ticket. Consume before encrypting, including
// on an encryption failure. Live sessions would need a separate durable store.
func (k ticket) wrap(key []byte, ev api.RuntimePlacementEvidence, now time.Time, q tr.Request, pop []byte, valid, authorized bool) ([]byte, error) {
	if err := k.authorize(ev, now, q, pop, valid, authorized); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(k.path, q.Nonce), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.New("spent challenge")
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, k.recipient, key, []byte(ev.Status.TrustBinding))
}
func checkKBS(tt *testing.T, k ticket, recipient *rsa.PrivateKey, ev, bad, loss api.RuntimePlacementEvidence, flags [2]bool) {
	tt.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		tt.Fatal(err)
	}
	defer clear(secret)
	d := testHash([]string{"RG/lab/recipient/v1", ev.Status.TrustBinding})
	pop, err := rsa.SignPSS(rand.Reader, recipient, crypto.SHA256, d[:], nil)
	if err != nil {
		tt.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct{ name, want string }{
		{"violation", "T verdict"}, {"loss", "T incomplete"}, {"stale", "T freshness"}, {"invalid-verifier", "T verdict"}, {"negative-authorization", "T verdict"},
		{"unknown-root", "CPU receipt"}, {"expired-gpu", "GPU receipt"}, {"other-device", "GPU receipt"}, {"corrupt-cert", "CPU receipt"}, {"invalid-gpu-signature", "GPU receipt"},
		{"wrong-lot", "request"}, {"wrong-sequence", "request"}, {"other-nonce", "request"}, {"no-possession", "possession"}, {"invalid-quote", "TPM"}, {"altered-T", "T signature"},
	} {
		tt.Run("KBS-"+tc.name, func(tst *testing.T) {
			l := k
			p := ev
			q := k.req
			sig := pop
			at := now
			v, a := flags[0], flags[1]
			switch tc.name {
			case "violation":
				p = bad
			case "loss":
				p = loss
			case "stale":
				at = at.Add(17 * time.Second)
			case "invalid-verifier":
				v = false
			case "negative-authorization":
				a = false
			case "unknown-root":
				l.cpuCA = k.gpuCA
			case "expired-gpu":
				l.gpu.Issued -= 61
			case "other-device":
				l.gpu.Subject += "x"
			case "corrupt-cert":
				l.cpu.Certificate = nil
			case "invalid-gpu-signature":
				l.gpu.Signature = nil
			case "wrong-lot":
				q.Lot++
			case "wrong-sequence":
				q.Sequence++
			case "other-nonce":
				q.Nonce = randomHash()
			case "no-possession":
				sig = nil
			case "invalid-quote":
				l.proof.QuoteSignature = nil
			case "altered-T":
				p.Status.CgroupID = "987"
			}
			raw, e := l.wrap(secret, p, at, q, sig, v, a)
			if raw != nil || e == nil || e.Error() != tc.want {
				tst.Fatalf("unexpected release or refusal reason: %v", e)
			}
		})
	}
	ciphertext, err := k.wrap(secret, ev, now, k.req, pop, flags[0], flags[1])
	if err != nil {
		tt.Fatal(err)
	}
	cleartext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, recipient, ciphertext, []byte(ev.Status.TrustBinding))
	if err != nil || !bytes.Equal(cleartext, secret) {
		tt.Fatal("requested key not recoverable by intended recipient")
	}
	clear(cleartext)
	if raw, e := k.wrap(secret, ev, now, k.req, pop, true, true); raw != nil || e == nil || e.Error() != "spent challenge" {
		tt.Fatal("replay")
	}
	tt.Log("KBS test key recovered once, replay refused. HardwareVerified=false ProductionRelease=false")
}
