package token

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func ownerPayload() Payload {
	p := gpuPayload()
	p.OwnerRequirements = &OwnerRequirements{
		Profile: OwnerProfileEnriched, OPADecisionID: "opa-lab",
		RegoRevision: strings.Repeat("b", 64), OPAInputSHA256: strings.Repeat("c", 64), OPAResponseSHA256: strings.Repeat("d", 64),
		RequireVM: true, RequireGPU: true, MaxAgeSeconds: 50,
		VMPCRSHA256: strings.Repeat("e", 64), GPUUEIDSHA256: strings.Repeat("f", 64),
	}
	return p
}

func TestOwnerSigningVectors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload Payload
	}{{"owner-v1", ownerPayload()}, {"nvidia-v1", gpuPayload()}} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/" + tc.name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			p := tc.payload
			p.IssuedAt, p.ExpiresAt = 1700000000, 1700000120
			b, err := json.Marshal(p)
			if err != nil || !bytes.Equal(b, bytes.TrimSpace(raw)) {
				t.Fatal("changed wire bytes", err)
			}
			_, input, err := GPUTransitInput(raw, time.Unix(1700000050, 0))
			if err != nil || input != base64.StdEncoding.EncodeToString(b) {
				t.Fatal("changed Transit input", err)
			}
		})
	}
}

func TestOwnerTransitAndSignatureBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{OwnerProfileControl, OwnerProfileEnriched} {
		t.Run(profile, func(t *testing.T) {
			p := ownerPayload()
			if profile == OwnerProfileControl {
				o := p.OwnerRequirements
				o.Profile, o.VMPCRSHA256, o.GPUUEIDSHA256 = profile, "", ""
			}
			raw, _ := json.Marshal(p)
			parsed, _, err := GPUTransitInput(raw, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			reply := "openbao:v3:" + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
			tok, err := AssembleGPU(parsed, reply, 3, pub)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := AssembleGPU(parsed, reply, 4, pub); err == nil {
				t.Fatal("wrong key version accepted")
			}
			tok.Payload.OwnerRequirements.OPADecisionID = "substituted"
			if Verify(pub, tok) == nil {
				t.Fatal("changed provenance accepted")
			}
			tok.Payload.OwnerRequirements = nil
			if Verify(pub, tok) == nil {
				t.Fatal("stripped profile accepted")
			}
		})
	}
}

func TestOwnerNegativeInputs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Payload){
		"missing-gpu-request":  func(p *Payload) { p.GPUAccessRequest = nil },
		"different-assignment": func(p *Payload) { p.EvidenceHash = strings.Repeat("3", 64) },
		"missing-policy-hash":  func(p *Payload) { p.PolicyHash = "" },
		"unknown-profile":      func(p *Payload) { p.OwnerRequirements.Profile = "unspecified" },
		"accidental-control":   func(p *Payload) { p.OwnerRequirements.Profile = OwnerProfileControl },
		"missing-vm":           func(p *Payload) { p.OwnerRequirements.VMPCRSHA256 = "" },
		"missing-gpu":          func(p *Payload) { p.OwnerRequirements.GPUUEIDSHA256 = "" },
		"optional-gpu":         func(p *Payload) { p.OwnerRequirements.RequireGPU = false },
		"optional-vm":          func(p *Payload) { p.OwnerRequirements.RequireVM = false },
		"age-zero":             func(p *Payload) { p.OwnerRequirements.MaxAgeSeconds = 0 },
		"age-excess":           func(p *Payload) { p.OwnerRequirements.MaxAgeSeconds = 51 },
		"no-id":                func(p *Payload) { p.OwnerRequirements.OPADecisionID = "" },
		"no-rego":              func(p *Payload) { p.OwnerRequirements.RegoRevision = "v1" },
		"no-input":             func(p *Payload) { p.OwnerRequirements.OPAInputSHA256 = "" },
		"no-response":          func(p *Payload) { p.OwnerRequirements.OPAResponseSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			p := ownerPayload()
			change(&p)
			raw, _ := json.Marshal(p)
			if _, _, err := GPUTransitInput(raw, time.Now()); err == nil {
				t.Fatal("invalid intent reached signing")
			}
			if err := Verify(pub, mint(t, priv, p)); err == nil {
				t.Fatal("signed invalid intent accepted")
			}
		})
	}
	raw, _ := json.Marshal(ownerPayload())
	for _, replace := range []string{`"require_vm":true,"require_vm":true`, `"require_vm":true,"untrusted":true`} {
		invalid := bytes.Replace(raw, []byte(`"require_vm":true`), []byte(replace), 1)
		if _, _, err := GPUTransitInput(invalid, time.Now()); err == nil {
			t.Fatal("ambiguous request accepted")
		}
		if _, err := Decode(`{"payload":` + string(invalid) + `}`); err == nil {
			t.Fatal("ambiguous annotation accepted")
		}
	}
}
