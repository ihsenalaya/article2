//go:build linux

package main

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	t "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func randomHash() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func TestSigningSourceExcludesMixing(tst *testing.T) {
	for _, r := range [][3]string{{"", "seed", "/pin"}, {"/keys", "", "/pin"}, {"", "", "relative"}} {
		if _, _, err := selectEvidenceSource(r[0], r[1], r[2]); err == nil {
			tst.Fatal("mixed or ambiguous key sources")
		}
	}
}

// TestTPMChain only accesses the disposable emulator socket made by run.sh.
// All identities, measurements, Kubernetes objects and network effects are lab fixtures.
func TestTPMChain(tst *testing.T) {
	socket := os.Getenv("RG_TEST_SWTPM")
	if socket == "" {
		tst.Skip("requires isolated swtpm via run.sh")
	}
	must := func(err error) {
		tst.Helper()
		if err != nil {
			tst.Fatal(err)
		}
	}
	dev, err := linuxudstpm.Open(socket)
	must(err)
	defer dev.Close()
	composite := sha256.Sum256(make([]byte, 4*32))
	tpl, err := tr.KeyTemplate(composite[:])
	must(err)
	create := func(area t.TPMTPublic) *t.CreatePrimaryResponse {
		resp, err := (t.CreatePrimary{PrimaryHandle: t.TPMRHOwner, InPublic: t.New2B(area)}).Execute(dev)
		must(err)
		return resp
	}
	ak := create(t.TPMTPublic{Type: t.TPMAlgRSA, NameAlg: t.TPMAlgSHA256,
		ObjectAttributes: t.TPMAObject{Restricted: true, SignEncrypt: true, FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true},
		Parameters: t.NewTPMUPublicParms(t.TPMAlgRSA, &t.TPMSRSAParms{
			Scheme: t.TPMTRSAScheme{Scheme: t.TPMAlgRSASSA, Details: t.NewTPMUAsymScheme(t.TPMAlgRSASSA, &t.TPMSSigSchemeRSASSA{HashAlg: t.TPMAlgSHA256})}, KeyBits: 2048})})
	subject := create(tpl)
	akArea, err := ak.OutPublic.Contents()
	must(err)
	akPublic, err := t.Pub(*akArea)
	must(err)
	akKey := akPublic.(*rsa.PublicKey)
	recipient, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	s := tr.Session{ID: "software-only", Nonce: randomHash(), Decision: randomHash(), Policy: randomHash(), Node: "lab-node", UID: "lab-uid", Cgroup: "123", Generation: 7, KeyName: hex.EncodeToString(subject.Name.Buffer), Recipient: fingerprint(x509.MarshalPKCS1PublicKey(&recipient.PublicKey)), GPU: "fixture-no-gpu", Assignment: randomHash(), Image: randomHash(), Model: randomHash()}
	nonce, err := s.Challenge()
	must(err)
	auth := func(resp *t.CreatePrimaryResponse) t.AuthHandle {
		return t.AuthHandle{Handle: resp.ObjectHandle, Name: resp.Name, Auth: t.PasswordAuth(nil)}
	}
	scheme := t.TPMTSigScheme{Scheme: t.TPMAlgNull}
	cert, err := (t.Certify{ObjectHandle: auth(subject), SignHandle: auth(ak), QualifyingData: t.TPM2BData{Buffer: nonce}, InScheme: scheme}).Execute(dev)
	must(err)
	quote, err := (t.Quote{SignHandle: auth(ak), QualifyingData: t.TPM2BData{Buffer: nonce}, InScheme: scheme, PCRSelect: tr.Selection()}).Execute(dev)
	must(err)
	sigBytes := func(s t.TPMTSignature) []byte { v, err := s.Signature.RSASSA(); must(err); return v.Sig.Buffer }
	proof := tr.Proof{Public: subject.OutPublic.Bytes(), Certify: cert.CertifyInfo.Bytes(), CertSignature: sigBytes(cert.Signature), Quote: quote.Quoted.Bytes(), QuoteSignature: sigBytes(quote.Signature)}
	pub, err := tr.VerifyTPM(akKey, composite[:], s, proof)
	must(err)
	tst.Log("swtpm AK certified T and signed a fresh quote for PCRs 0,2,4,7")
	for _, name := range []string{"wrong-AK", "bad-certification", "bad-quote", "changed-public", "unapproved-PCR", "stale-challenge", "other-UID", "other-GPU", "other-recipient", "other-policy", "other-assignment", "other-session", "other-generation", "other-decision", "other-leaf"} {
		tst.Run(name, func(tt *testing.T) {
			ak := *akKey
			ss := s
			pp := proof
			m := composite
			flip := func(b []byte) []byte { x := append([]byte(nil), b...); x[len(x)-1] ^= 1; return x }
			switch name {
			case "wrong-AK":
				other, e := rsa.GenerateKey(rand.Reader, 2048)
				if e != nil {
					tt.Fatal(e)
				}
				ak = other.PublicKey
			case "bad-certification":
				pp.CertSignature = flip(pp.CertSignature)
			case "bad-quote":
				pp.QuoteSignature = flip(pp.QuoteSignature)
			case "changed-public":
				pp.Public = flip(pp.Public)
			case "unapproved-PCR":
				m[0] ^= 1
			case "stale-challenge":
				ss.Nonce = randomHash()
			case "other-UID":
				ss.UID += "x"
			case "other-GPU":
				ss.GPU += "x"
			case "other-recipient":
				ss.Recipient = randomHash()
			case "other-policy":
				ss.Policy = randomHash()
			case "other-assignment":
				ss.Assignment = randomHash()
			case "other-session":
				ss.ID += "x"
			case "other-generation":
				ss.Generation++
			case "other-decision":
				ss.Decision = randomHash()
			case "other-leaf":
				ss.Cgroup = "124"
			}
			if _, err := tr.VerifyTPM(&ak, m[:], ss, pp); err == nil {
				tt.Fatal("accepted altered proof")
			}
		})
	}
	cp, ca, err := issueFixture("cpu.invalid", hex.EncodeToString(nonce), fingerprint(x509.MarshalPKCS1PublicKey(akKey)), s.Node)
	must(err)
	gp, ga, err := issueFixture("gpu.invalid", hex.EncodeToString(nonce), s.GPU, s.Assignment)
	must(err)
	cpu, gpu := cp.id(), gp.id()
	req := tr.Request{Lot: 1, Sequence: 1, Nonce: randomHash()}
	binding, err := s.Binding(proof, cpu, gpu, req)
	must(err)
	pin := tr.Pin{Handle: uint32(subject.ObjectHandle), KeyName: s.KeyName, Composite: hex.EncodeToString(composite[:]), Binding: binding, Node: s.Node, UID: s.UID, Cgroup: s.Cgroup, Decision: s.Decision, Policy: s.Policy, Generation: s.Generation}
	signer, err := tr.Open(dev, pin)
	must(err)
	policy := api.RuntimeSecurityPolicy{}
	policy.Namespace = "workloads"
	policy.Name = "guarded-policy"
	policy.Generation = s.Generation
	policy.Spec.Binding.DecisionID = "decision-1"
	policy.Spec.Binding.PodUID = s.UID
	policy.Spec.Binding.NodeIdentity = s.Node
	policy.Spec.TargetRef.Name = "guarded-pod"
	policy.Spec.TargetRef.Namespace = "workloads"
	policy.Spec.Derivation.DecisionHash = s.Decision
	policy.Spec.Derivation.PolicyHash = s.Policy
	policy.Spec.EnforcementMode = "enforce"
	agentImage := "lab/agent@sha256:" + randomHash()
	policy.Spec.AgentIntegrity.ExpectedImageDigest = agentImage
	dir := tst.TempDir()
	write := func(name string, v any) string {
		b, e := json.Marshal(v)
		must(e)
		p := filepath.Join(dir, name)
		must(os.WriteFile(p, b, 0600))
		return p
	}
	pol := write("policy.json", policy)
	emit := func(loss int64, denied bool) api.RuntimePlacementEvidence {
		sch := runtime.NewScheme()
		must(api.AddToScheme(sch))
		c := fake.NewClientBuilder().WithScheme(sch).WithStatusSubresource(&api.RuntimePlacementEvidence{}).Build()
		now := time.Now().UTC().Truncate(time.Second)
		info := trackedPod{podUID: s.UID, targetRef: types.NamespacedName{Name: "guarded-pod", Namespace: "workloads"}, cgroupIDs: []uint64{99, 123}, decisionID: "decision-1", decisionHash: s.Decision, policyHash: s.Policy, policyGeneration: s.Generation, lastAuthSync: now}
		acc := newAccumulator()
		acc.byCID[99] = counters{DeviceAccessDenied: 999}
		acc.byCID[123] = counters{DeviceAccessAllowed: 1}
		if denied {
			acc.byCID[123] = counters{ConnectDenied: 1}
		}
		_, _, ok := emitEvidence(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)), c, types.NamespacedName{Name: policy.Name, Namespace: policy.Namespace}, info, acc, signer, agentImage, s.Node, "aiops-system", api.EvidenceModeReal, "lab-epoch", randomHash(), now, 0, loss)
		if !ok {
			tst.Fatal("agent failed to sign bound evidence")
		}
		var ev api.RuntimePlacementEvidence
		must(c.Get(context.Background(), types.NamespacedName{Name: policy.Name, Namespace: "aiops-system"}, &ev))
		if ev.Status.CgroupID != "123" || ev.Status.Behavior.DeviceAccessDenied != 0 {
			tst.Fatal("aggregated another leaf")
		}
		return ev
	}
	var verified [2]bool
	verify := func(ev api.RuntimePlacementEvidence, b string, wantValid, wantCompliant bool) {
		tst.Helper()
		cmd := exec.Command("/lab/verify-evidence", "--policy-file", pol, "--evidence-file", write("T.json", ev), "--p256-public-hex", hex.EncodeToString(elliptic.Marshal(pub.Curve, pub.X, pub.Y)), "--trust-binding-sha256", b, "--max-age", "15s")
		out, err := cmd.CombinedOutput()
		var flags map[string]any
		if json.Unmarshal(out, &flags) != nil || (err == nil) != wantValid || flags["valid"] != wantValid || flags["authorized_and_compliant"] != wantCompliant {
			tst.Fatalf("unexpected verifier verdict %v %s", err, out)
		}
		verified = [2]bool{flags["valid"].(bool), flags["authorized_and_compliant"].(bool)}
	}
	ev := emit(0, false)
	verify(ev, binding, true, true)
	positive := verified
	bad := emit(0, true)
	verify(bad, binding, true, false)
	missing := emit(-1, false)
	if !missing.Status.LossUnknown || missing.Status.Conformance != "incomplete" {
		tst.Fatal("loss was treated as zero")
	}
	verify(missing, binding, false, false)
	checkKBS(tst, ticket{s, req, cp, gp, ca, ga, akKey, &recipient.PublicKey, composite[:], proof, dir}, recipient, ev, bad, missing, positive)
	verify(emit(2, false), binding, false, false)
	verify(ev, randomHash(), false, true)
	tst.Log("native agent -> P-256 -> external verifier: positive, violation, loss, read error and wrong binding")
	payload := evidence.PayloadFromObject(&ev)
	signature := evidence.SignatureFromObject(&ev)
	for _, name := range []string{"lot", "sequence", "release-challenge", "cpu-proof", "gpu-proof", "algorithm", "substituted-leaf", "tampered-T"} {
		tst.Run(name, func(tt *testing.T) {
			a, b, q, p, sig := cpu, gpu, req, payload, signature
			switch name {
			case "lot":
				q.Lot++
			case "sequence":
				q.Sequence++
			case "release-challenge":
				q.Nonce = randomHash()
			case "cpu-proof":
				a = randomHash()
			case "gpu-proof":
				b = randomHash()
			case "algorithm":
				sig.Algorithm = "ed25519"
			case "substituted-leaf":
				p.CgroupID = "99"
			case "tampered-T":
				p.Behavior.DeviceAccessDenied++
			}
			h, e := s.Binding(proof, a, b, q)
			if e != nil || evidence.VerifyP256(pub, h, p, sig) == nil {
				tt.Fatal("wrong context or T accepted")
			}
		})
	}
	// A key with an empty password must NOT provide a second signing path.
	_, err = (t.Sign{KeyHandle: auth(subject), Digest: t.TPM2BDigest{Buffer: nonce}, InScheme: scheme, Validation: t.TPMTTKHashCheck{Tag: t.TPMSTHashCheck, Hierarchy: t.TPMRHNull}}).Execute(dev)
	if err == nil {
		tst.Fatal("password bypassed PCR policy")
	}
	tst.Log("password-only signature rejected")
	_, err = (t.PCRExtend{PCRHandle: t.AuthHandle{Handle: t.TPMHandle(7), Auth: t.PasswordAuth(nil)}, Digests: t.TPMLDigestValues{Digests: []t.TPMTHA{{HashAlg: t.TPMAlgSHA256, Digest: nonce}}}}).Execute(dev)
	must(err)
	if _, err = evidence.SignWith(signer, payload.MonitorID, payload); err == nil || !errors.Is(err, t.TPMRCValue) {
		tst.Fatalf("expected PCR value rejection, got %v", err)
	}
	tst.Logf("signing refused after PCR 7 change: %v", err)
}
