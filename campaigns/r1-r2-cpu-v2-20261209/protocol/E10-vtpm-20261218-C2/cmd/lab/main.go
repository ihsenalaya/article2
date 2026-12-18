//go:build e10lab && linux

// Local-only lab. Contains no TPM device transport. All platform identities,
// Pods and workload observations in this emitter are explicit fixtures.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	t "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"os"
	e10 "runtimeguard.local/e10"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func need(c bool) {
	if !c {
		panic("lab invariant")
	}
}
func wire(v any) []byte { b, e := json.Marshal(v); must(e); return b }
func printJSON(v any)   { must(json.NewEncoder(os.Stdout).Encode(v)) }
func point(k *ecdsa.PublicKey) string {
	return hex.EncodeToString(elliptic.Marshal(elliptic.P256(), k.X, k.Y))
}

var composite = sha256.Sum256(make([]byte, 4*32))

type Params struct {
	Session  tr.Session
	Anchor   tr.Request
	CPU, GPU string
}
type Attestation struct {
	Params
	Proof tr.Proof
	AK    []byte
}

func enroll(a Attestation) (e10.Enrollment, *ecdsa.PublicKey) {
	ak, e := x509.ParsePKCS1PublicKey(a.AK)
	must(e)
	pub, e := tr.VerifyTPM(ak, composite[:], a.Session, a.Proof)
	must(e)
	challenge, e := a.Session.Challenge()
	must(e)
	bind, e := a.Session.Binding(a.Proof, a.CPU, a.GPU, a.Anchor)
	must(e)
	return e10.Enrollment{Session: a.Session, Binding: bind, Challenge: hex.EncodeToString(challenge), Evidence: e10.Hash(wire(a))}, pub
}
func policy(s tr.Session) api.RuntimeSecurityPolicy {
	var p api.RuntimeSecurityPolicy
	p.Name = "policy"
	p.Namespace = "lab"
	p.Generation = s.Generation
	p.Spec.Binding.DecisionID = "demo"
	p.Spec.Binding.PodUID = s.UID
	p.Spec.Binding.NodeIdentity = s.Node
	p.Spec.TargetRef.Name = "model"
	p.Spec.TargetRef.Namespace = "lab"
	p.Spec.Derivation.DecisionHash = s.Decision
	p.Spec.Derivation.PolicyHash = s.Policy
	p.Spec.EnforcementMode = "enforce"
	p.Spec.AgentIntegrity.ExpectedImageDigest = "lab/agent@sha256:" + s.Image
	return p
}
func issue(signer *tr.Signer, en e10.Enrollment, n int64, prior, state string) []byte {
	s := en.Session
	pol := policy(s)
	var item api.RuntimePlacementEvidence
	item.Spec.NodeName = s.Node
	item.Spec.TargetRef.Name = pol.Spec.TargetRef.Name
	item.Spec.TargetRef.Namespace = pol.Spec.TargetRef.Namespace
	item.Spec.PolicyRef.Name = pol.Name
	item.Spec.PolicyRef.Namespace = pol.Namespace
	now := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	st := &item.Status
	st.DecisionID = "demo"
	st.DecisionHash = s.Decision
	st.PolicyHash = s.Policy
	st.PolicyGeneration = s.Generation
	st.MonitorEpoch = en.Challenge
	st.MonitorID = "e10-cpu"
	st.PodUID = s.UID
	st.CgroupID = s.Cgroup
	st.TrustBinding = en.Binding
	st.AuthorizationState = "authorized"
	st.HookSetDigest = e10.Hash([]byte("simulated"))
	st.AgentIntegrity.DigestVerified = true
	st.AgentIntegrity.ImageDigest = pol.Spec.AgentIntegrity.ExpectedImageDigest
	st.EvidenceMode = api.EvidenceModeReal // native verifier data format. No hardware observation.
	st.EvidenceSequence = n
	st.PreviousEvidenceDigest = prior
	st.LastHeartbeat = now
	st.LastAuthorizationSync = now
	st.Signature.IssuedAt = now
	st.Signature.ExpiresAt = metav1.NewTime(now.Add(30 * time.Second))
	st.Conformance = "conform"
	switch state {
	case "deny":
		st.Conformance = "violation"
		st.Behavior.ConnectDenied = 1
	case "revoked":
		st.AuthorizationState = "revoked"
		st.RevokedAt = &now
	case "incomplete":
		st.Conformance = "incomplete"
		st.LossUnknown = true
	case "ok":
	default:
		panic("unknown lab state")
	}
	sig, err := evidence.SignWith(signer, st.MonitorID, evidence.PayloadFromObject(&item))
	must(err)
	st.Signature.Algorithm = sig.Algorithm
	st.Signature.KeyIdentifier = sig.KeyIdentifier
	st.Signature.PayloadDigest = sig.PayloadDigest
	st.Signature.Signature = sig.SignatureHex
	return wire(item)
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "verify" {
		var a Attestation
		must(json.NewDecoder(os.Stdin).Decode(&a))
		en, k := enroll(a)
		printJSON(map[string]any{"enrollment": en, "point": point(k), "policy": policy(a.Session)})
		return
	}
	path := os.Getenv("RG_TEST_SWTPM")
	st, err := os.Lstat(path)
	must(err)
	need(st.Mode()&os.ModeSocket != 0)
	dev, err := linuxudstpm.Open(path)
	must(err)
	defer dev.Close()
	tpl, err := tr.KeyTemplate(composite[:])
	must(err)
	create := func(area t.TPMTPublic) *t.CreatePrimaryResponse {
		r, e := (t.CreatePrimary{PrimaryHandle: t.TPMRHOwner, InPublic: t.New2B(area)}).Execute(dev)
		must(e)
		return r
	}
	ak := create(t.TPMTPublic{Type: t.TPMAlgRSA, NameAlg: t.TPMAlgSHA256,
		ObjectAttributes: t.TPMAObject{Restricted: true, SignEncrypt: true, FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true},
		Parameters:       t.NewTPMUPublicParms(t.TPMAlgRSA, &t.TPMSRSAParms{Scheme: t.TPMTRSAScheme{Scheme: t.TPMAlgRSASSA, Details: t.NewTPMUAsymScheme(t.TPMAlgRSASSA, &t.TPMSSigSchemeRSASSA{HashAlg: t.TPMAlgSHA256})}, KeyBits: 2048})})
	subject := create(tpl)
	aa, err := ak.OutPublic.Contents()
	must(err)
	pk, err := t.Pub(*aa)
	must(err)
	akbytes := x509.MarshalPKCS1PublicKey(pk.(*rsa.PublicKey))
	keyName := hex.EncodeToString(subject.Name.Buffer)
	printJSON(map[string]any{"AK": akbytes, "KeyName": keyName})
	auth := func(resp *t.CreatePrimaryResponse) t.AuthHandle {
		return t.AuthHandle{Handle: resp.ObjectHandle, Name: resp.Name, Auth: t.PasswordAuth(nil)}
	}
	sigBytes := func(s t.TPMTSignature) []byte { r, e := s.Signature.RSASSA(); must(e); return r.Sig.Buffer }
	scan := bufio.NewScanner(os.Stdin)
	var en e10.Enrollment
	var signer *tr.Signer
	var seq int64
	var prior string
	for scan.Scan() {
		var in struct {
			Op, State string
			Request   e10.Request
			Params    Params
		}
		must(json.Unmarshal(scan.Bytes(), &in))
		if in.Op == "enroll" {
			s := in.Params.Session
			need(s.KeyName == keyName)
			nonce, e := s.Challenge()
			must(e)
			scheme := t.TPMTSigScheme{Scheme: t.TPMAlgNull}
			cert, e := (t.Certify{ObjectHandle: auth(subject), SignHandle: auth(ak), QualifyingData: t.TPM2BData{Buffer: nonce}, InScheme: scheme}).Execute(dev)
			must(e)
			quote, e := (t.Quote{SignHandle: auth(ak), QualifyingData: t.TPM2BData{Buffer: nonce}, InScheme: scheme, PCRSelect: tr.Selection()}).Execute(dev)
			must(e)
			a := Attestation{Params: in.Params, AK: akbytes, Proof: tr.Proof{Public: subject.OutPublic.Bytes(), Certify: cert.CertifyInfo.Bytes(), CertSignature: sigBytes(cert.Signature), Quote: quote.Quoted.Bytes(), QuoteSignature: sigBytes(quote.Signature)}}
			en, _ = enroll(a)
			pin := tr.Pin{Handle: uint32(subject.ObjectHandle), KeyName: keyName, Composite: hex.EncodeToString(composite[:]), Binding: en.Binding, Node: s.Node, UID: s.UID, Cgroup: s.Cgroup, Decision: s.Decision, Policy: s.Policy, Generation: s.Generation}
			signer, e = tr.Open(dev, pin)
			must(e)
			seq = 0
			prior = ""
			printJSON(a)
			continue
		}
		need(signer != nil && (in.Op == "issue" || in.Op == "report-only" || in.Op == "extend-lab-PCR"))
		seq++
		raw := issue(signer, en, seq, prior, in.State)
		var obj api.RuntimePlacementEvidence
		must(json.Unmarshal(raw, &obj))
		prior = obj.Status.Signature.PayloadDigest
		if in.Op == "report-only" {
			printJSON(map[string]any{"report": raw})
			continue
		}
		if in.Op == "extend-lab-PCR" {
			// Disposable Unix-domain software TPM only. No device handle.
			_, e := (t.PCRExtend{PCRHandle: t.AuthHandle{Handle: t.TPMHandle(7), Auth: t.PasswordAuth(nil)}, Digests: t.TPMLDigestValues{Digests: []t.TPMTHA{{HashAlg: t.TPMAlgSHA256, Digest: bytes.Repeat([]byte{7}, 32)}}}}).Execute(dev)
			must(e)
		}
		sig, e := e10.SignRequest(signer, en, in.Request, raw, time.Now())
		if e != nil {
			printJSON(map[string]any{"refused": e.Error(), "report": raw})
			continue
		}
		printJSON(map[string]any{"signature": sig, "report": raw})
	}
	must(scan.Err())
}
