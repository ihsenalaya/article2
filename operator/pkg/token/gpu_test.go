package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func gpuPayload() Payload {
	h := strings.Repeat("a", 64)
	return Payload{
		DecisionID: "lab", DecisionEpoch: 1, DecisionVersion: 1, DecisionNonce: "unique", PodUID: "u",
		PodSpecHash: h, ImageDigest: "test.invalid/model@sha256:" + h, ModelDigest: h, NodeIdentity: "node",
		GPUIdentity: "GPU-11111111-2222-3333-4444-555555555555", RuntimeClass: "nvidia",
		EvidenceHash: h, PolicyHash: h, IssuedAt: time.Now().Unix() - 1, ExpiresAt: time.Now().Unix() + 120,
		ExecPolicyRequest:    &ExecPolicyRequest{DefaultAction: "deny", EnforcementMode: "enforce", AllowedPaths: []string{"/test/python"}},
		FilePolicyRequest:    &FilePolicyRequest{DefaultAction: "deny", AllowedPaths: []string{"/dev/null"}},
		NetworkPolicyRequest: &NetworkPolicyRequest{DefaultAction: "deny", AllowedCIDRs: []string{"192.0.2.1/32"}, AllowedPorts: []int32{443}},
		GPUAccessRequest:     &GPUAccessRequest{AssignmentSHA256: h, AllowedDevicePaths: []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"}},
	}
}

func TestGPUInvalidSignedRequests(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Payload){
		"audit":         func(p *Payload) { p.ExecPolicyRequest.EnforcementMode = "audit" },
		"missing-net":   func(p *Payload) { p.NetworkPolicyRequest = nil },
		"broad-net":     func(p *Payload) { p.NetworkPolicyRequest.AllowedCIDRs = []string{"192.0.2.0/24"} },
		"wild-port":     func(p *Payload) { p.NetworkPolicyRequest.AllowedPorts = []int32{0} },
		"file-allow":    func(p *Payload) { p.FilePolicyRequest.DefaultAction = "allow" },
		"file-grant":    func(p *Payload) { p.FilePolicyRequest.AllowedPaths = []string{"/dev/nvidia1"} },
		"file-deny":     func(p *Payload) { p.FilePolicyRequest.DeniedPaths = []string{"/dev/nvidiactl"} },
		"uid":           func(p *Payload) { p.PodUID = "" },
		"model":         func(p *Payload) { p.ModelDigest = "latest" },
		"uuid":          func(p *Payload) { p.GPUIdentity = "H100" },
		"allocation":    func(p *Payload) { p.GPUAccessRequest.AssignmentSHA256 = "" },
		"unversioned":   func(p *Payload) { p.ImageDigest = "lab:latest" },
		"handler":       func(p *Payload) { p.RuntimeClass = "runc" },
		"duplicate":     func(p *Payload) { p.GPUAccessRequest.AllowedDevicePaths = []string{"/dev/nvidia0", "/dev/nvidia0"} },
		"other-device":  func(p *Payload) { p.GPUAccessRequest.AllowedDevicePaths = []string{"/dev/nvidia1"} },
		"glob":          func(p *Payload) { p.GPUAccessRequest.AllowedDevicePaths = []string{"/dev/nvidia*"} },
		"null":          func(p *Payload) { p.GPUAccessRequest.AllowedDevicePaths = nil },
		"traversal":     func(p *Payload) { p.FilePolicyRequest.AllowedPaths = []string{"/dev/../dev/nvidia0"} },
		"long-path":     func(p *Payload) { p.FilePolicyRequest.AllowedPaths = []string{"/" + strings.Repeat("x", 255)} },
		"future":        func(p *Payload) { p.IssuedAt = time.Now().Unix() + 90 },
		"unsafe-number": func(p *Payload) { p.DecisionEpoch = 1 << 53 },
	} {
		t.Run(name, func(t *testing.T) {
			p := gpuPayload()
			change(&p)
			data, _ := json.Marshal(p)
			if _, _, err := GPUTransitInput(data, time.Now()); err == nil {
				t.Fatal("prepared invalid request")
			}
			if err := Verify(pub, mint(t, key, p)); err == nil {
				t.Fatal("valid signature hid invalid policy")
			}
		})
	}
}

func TestGPUTransitWire(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := gpuPayload()
	p.GPUAccessRequest.AllowedDevicePaths = []string{}
	body, _ := json.Marshal(p)
	parsed, encoded, err := GPUTransitInput(body, time.Now())
	if err != nil || encoded != base64.StdEncoding.EncodeToString(body) {
		t.Fatal("encoding", err)
	}
	reply := "openbao:v3:" + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	tok, err := AssembleGPU(parsed, reply, 3, pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(tok)
	if _, err = Decode(string(raw)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", "openbao:v3:abcd", reply + "\n", strings.Replace(reply, "v3", "v03", 1)} {
		if _, err = AssembleGPU(parsed, bad, 3, pub); err == nil {
			t.Fatal("invalid signing response")
		}
	}
	for _, prefix := range []string{`"unknown":0,`, `"gpu_identity":"other",`} {
		bad := strings.Replace(string(raw), `"gpu_identity":`, prefix+`"gpu_identity":`, 1)
		if _, err = Decode(bad); err == nil {
			t.Fatal("invalid token structure")
		}
	}
	parsed.GPUAccessRequest.AllowedDevicePaths = []string{"/dev/nvidia0"}
	if _, err = AssembleGPU(parsed, reply, 3, pub); err == nil {
		t.Fatal("grant added after signing")
	}
}

func TestGPULegacyWire(t *testing.T) {
	p := gpuPayload()
	p.GPUAccessRequest = nil
	data, err := json.Marshal(p)
	if err != nil || bytes.Contains(data, []byte("gpu_access_request")) {
		t.Fatal("legacy wire format changed")
	}
	// Include the historical optional identifier without requesting the new profile.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, mint(t, key, p)); err != nil {
		t.Fatal("legacy signature rejected", err)
	}
}
