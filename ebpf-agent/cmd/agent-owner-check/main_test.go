package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/gpugate"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

func ownerInput(t *testing.T, tc string) input {
	t.Helper()
	wire := func(v any) []byte {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	hash := func(v any) string {
		s, e := platform.CanonicalSHA256Hex(v)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	kp := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return pub, key
	}
	dp, dk := kp()
	vp, vk := kp()
	i := input{DecisionKey: hex.EncodeToString(dp), VerifierKey: hex.EncodeToString(vp), ExpectedAgent: "test.invalid/agent@sha256:" + strings.Repeat("3", 64)}
	now := time.Now().Unix()
	raw, e := os.ReadFile("../../../operator/pkg/token/testdata/owner-v1.json")
	if e != nil {
		t.Fatal(e)
	}
	var d token.Payload
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	d.IssuedAt = now - 20
	d.ExpiresAt = now + 120
	if tc == "control" {
		d.OwnerRequirements.Profile = token.OwnerProfileControl
		d.OwnerRequirements.VMPCRSHA256 = ""
		d.OwnerRequirements.GPUUEIDSHA256 = ""
	}
	tok := token.Token{Payload: d, Signature: platform.Ed25519Sign(dk, wire(d))}
	i.Decision.Object = map[string]any{
		"apiVersion": "aiops.imperium.io/v1alpha1", "kind": "AIPlacementDecision",
		"metadata": map[string]any{"name": "lab", "namespace": "lab", "annotations": map[string]any{token.AnnotationKey: string(wire(tok))}},
		"status":   map[string]any{"decision": "allow"}, "spec": map[string]any{"targetRef": map[string]any{"name": "probe", "namespace": "lab"}},
	}
	pod := &i.Pod
	pod.Name = "probe"
	pod.Namespace = "lab"
	pod.UID = types.UID(d.PodUID)
	pod.Spec.RuntimeClassName = &d.RuntimeClass
	pod.Spec.NodeName = d.NodeIdentity
	pod.Spec.Containers = []core.Container{{Name: "vllm", Image: d.ImageDigest, Resources: core.ResourceRequirements{Limits: core.ResourceList{"nvidia.com/gpu": resource.MustParse("1")}}}}
	q := api.OwnerRequirements(*d.OwnerRequirements)
	p := &i.Policy
	p.Generation = 1
	p.Namespace = "lab"
	p.Spec = api.RuntimeSecurityPolicySpec{
		PlacementDecisionRef: api.ObjectReference{Name: "lab", Namespace: "lab"},
		TargetRef:            api.ObjectReference{Name: "probe", Namespace: "lab"},
		Binding:              api.PlacementBinding{DecisionID: d.DecisionID, DecisionVersion: 1, DecisionEpoch: 1, DecisionNonce: d.DecisionNonce, PodUID: d.PodUID, PodSpecHash: d.PodSpecHash, ImageDigest: d.ImageDigest, ModelDigest: d.ModelDigest, NodeIdentity: d.NodeIdentity, RuntimeClass: d.RuntimeClass, GPUIdentity: d.GPUIdentity, GPUAssignmentHash: d.GPUAccessRequest.AssignmentSHA256},
		EnforcementMode:      "enforce", AgentIntegrity: api.AgentIntegritySpec{ExpectedImageDigest: i.ExpectedAgent},
		Exec:              api.ExecPolicy{DefaultAction: "deny", AllowedPaths: d.ExecPolicyRequest.AllowedPaths},
		FileAccess:        api.FileAccessPolicy{DefaultAction: "deny", AllowedPathPrefixes: d.FilePolicyRequest.AllowedPaths},
		NetworkEgress:     api.NetworkEgressPolicy{DefaultAction: "deny", AllowedCIDRs: d.NetworkPolicyRequest.AllowedCIDRs, AllowedPorts: d.NetworkPolicyRequest.AllowedPorts},
		DeviceAccess:      api.DeviceAccessPolicy{DefaultAction: "deny", Vendor: "nvidia", RequireConfidentialGPU: true, AllowedDevicePaths: d.GPUAccessRequest.AllowedDevicePaths},
		OwnerRequirements: &q,
	}
	var material map[string]any
	if err := json.Unmarshal(wire(p.Spec), &material); err != nil {
		t.Fatal(err)
	}
	delete(material, "derivation")
	h := hash(material)
	p.Spec.Derivation = api.PolicyDerivationTrace{DerivationVersion: token.GPUOwnerProfile, TokenHash: hash(tok), EvidenceHash: d.EvidenceHash, UpstreamPolicyHash: d.PolicyHash, DecisionHash: hash(d), PolicyHash: h}
	p.Status.Attestation = &api.AttestationStatus{Allowed: true, Reason: "Untrusted input"}
	vm := gpugate.Component{State: "valid", Issued: now - 5, EvidenceSHA256: hash("vm"), ReferenceSHA256: strings.Repeat("e", 64)}
	gpu := gpugate.Component{State: "valid", Issued: now - 5, EvidenceSHA256: hash("gpu"), ReferenceSHA256: strings.Repeat("f", 64)}
	v := &gpugate.OwnerVerdict{VM: vm, GPU: gpu, Recipient: hash("recipient")}
	x := gpugate.Statement{Session: "session", Boot: "boot", PID: 12, Name: "vllm", Container: hash("container"), Binding: hash("binding"), Decision: hash(d), Policy: h, Challenge: hash("challenge"), Evidence: hash("bundle"), KeyName: "test", Issued: now, Expires: now + 15, OwnerVerdict: v,
		Leaf: policy.VerifiedLeaf{UID: d.PodUID, Node: d.NodeIdentity, GPU: d.GPUIdentity, AssignmentSHA256: d.EvidenceHash, ImageDigest: d.ImageDigest, ModelDigest: d.ModelDigest, PodSpecHash: d.PodSpecHash, RuntimeClass: d.RuntimeClass, Cgroup: 31, Generation: 1}}
	i.Local = gpugate.Local{Session: x.Session, Boot: x.Boot, Container: x.Container, Name: x.Name, Binding: x.Binding, Decision: x.Decision, Policy: x.Policy, Node: d.NodeIdentity, UID: d.PodUID, Cgroup: "31", KeyName: x.KeyName, PID: 12, Generation: 1, LeafID: 31, Challenge: x.Challenge, Recipient: v.Recipient}
	switch tc {
	case "vm":
		v.VM.ReferenceSHA256 = hash("other")
	case "gpu":
		v.GPU.ReferenceSHA256 = hash("other")
	case "no-vm":
		v.VM = gpugate.Component{State: "absent"}
	case "no-gpu":
		v.GPU = gpugate.Component{State: "absent"}
	case "stale":
		v.VM.Issued = now - 50
	case "acquire":
		v.GPU = gpugate.Component{State: "acquisition_error"}
	case "invalid":
		v.GPU = gpugate.Component{State: "invalid"}
	case "status-only":
		x.OwnerVerdict = nil
	case "session":
		i.Local.Session = "another"
	case "recipient":
		i.Local.Recipient = hash("other")
	case "challenge":
		i.Local.Challenge = hash("other")
	case "restart":
		i.Local.Container = hash("other")
	case "pid":
		i.Local.PID++
	case "uid":
		pod.UID = "other"
	case "generation":
		p.Generation++
	case "tamper":
		p.Spec.OwnerRequirements.VMPCRSHA256 = hash("other")
	case "downgrade":
		p.Spec.OwnerRequirements = nil
	case "forged":
		v.GPU.State = "absent"
	case "unavailable":
		i.Decision.Object = nil
	case "expiry":
		x.Issued = now - 15
		x.Expires = now
	}
	body := wire(x)
	signature := hex.EncodeToString(ed25519.Sign(vk, append([]byte(gpugate.Domain), body...)))
	if tc == "unsigned" {
		signature = ""
	}
	i.Permit = wire(gpugate.Envelope{Body: body, Signature: signature})
	if tc == "unavailable" {
		return i
	}
	var out input
	if issues, err := kjson.UnmarshalStrict(wire(&i), &out); err != nil || len(issues) > 0 {
		t.Fatal(err, issues)
	}
	return out
}

func TestOwnerSnapshots(t *testing.T) {
	for test, want := range map[string]string{
		"ok": "Approved", "control": "Approved", "vm": "VMReferenceMismatch", "gpu": "GPUReferenceMismatch", "no-vm": "VMProofMissing", "no-gpu": "GPUProofMissing",
		"stale": "VMExpired", "acquire": "GPUAcquisitionError", "invalid": "GPUInvalid",
		"unsigned": "", "session": "", "recipient": "", "challenge": "", "restart": "", "pid": "", "uid": "", "generation": "", "tamper": "", "downgrade": "", "forged": "", "status-only": "", "expiry": "", "unavailable": "",
	} {
		t.Run(test, func(t *testing.T) {
			i := ownerInput(t, test)
			got := check(&i)
			if got.Allowed != (want == "Approved") || (want != "" && got.Reason != want) || (want == "") != (got.Attestation == nil) {
				t.Fatalf("got %+v, want %q", got, want)
			}
			if a := got.Attestation; a != nil {
				valid := test == "ok" || test == "control" || test == "vm" || test == "gpu"
				if a.Valid != valid || a.Allowed != got.Allowed || a.Reason != got.Reason || a.VerdictSHA256 == "" {
					t.Fatalf("inconsistent status %+v", a)
				}
				for _, c := range []api.ComponentStatus{a.VM, a.GPU} {
					if c.State == "absent" && (c.ReferenceSHA256 != "" || c.EvidenceSHA256 != "") {
						t.Fatal("invented absent digest")
					}
				}
			}
		})
	}
}
