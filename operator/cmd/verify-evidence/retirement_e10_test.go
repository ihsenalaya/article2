package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/controller"
	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
	"io"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// Ephemeral software signer for isolated fixtures only. No TPM claim, no key release.
type fixtureP256 struct {
	*ecdsa.PrivateKey
	binding string
}

func (s fixtureP256) Bind(p evidence.Payload) (string, error) { return s.binding, nil }
func (s fixtureP256) Sign(rng io.Reader, hash []byte, _ crypto.SignerOpts) ([]byte, error) {
	r, v, err := ecdsa.Sign(rng, s.PrivateKey, hash)
	if err != nil {
		return nil, err
	}
	n := s.Curve.Params().N
	if v.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		v.Sub(n, v)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	v.FillBytes(out[32:])
	return out, nil
}
func TestE10RevokedP256(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/token/testdata/owner-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var pl token.Payload
	if err = json.Unmarshal(raw, &pl); err != nil {
		t.Fatal(err)
	}
	pl.IssuedAt = time.Now().Unix() - 1
	pl.ExpiresAt = pl.IssuedAt + 120
	pub, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(pl)
	signed, _ := json.Marshal(token.Token{Payload: pl, Signature: platform.Ed25519Sign(signing, wire)})
	spec, err := controller.DeriveOwnerPolicy(string(signed), pub, "example.invalid/agent@sha256:"+strings.Repeat("a", 64), "rg-h0", "d-lab", "lab")
	if err != nil {
		t.Fatal(err)
	}
	before := api.RuntimeSecurityPolicy{ObjectMeta: metav1.ObjectMeta{Generation: 2, Namespace: "rg-h0", Name: "d-lab"}, Spec: spec}
	before.Status.Decision = "active"
	before.Status.ObservedGeneration = 2
	before.Status.VerificationStatus = api.VerificationStatusVerified
	after := before.DeepCopy()
	after.Status.Decision = "rejected"
	after.Status.VerificationStatus = api.VerificationStatusFailed
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	binding := strings.Repeat("b", 64)
	for _, v := range []string{"allow", "revoked", "unknown", "withdrawn-generation-changed", "stale", "incomplete", "bad-binding", "altered-signature", "changed-owner", "stripped-owner", "downgrade", "wrong-assignment"} {
		t.Run(v, func(t *testing.T) {
			p := after.DeepCopy()
			if v == "allow" {
				p = before.DeepCopy()
			}
			_, e := signedFixture(t, priv, now)
			e.Spec.PolicyRef = api.ObjectReference{Name: p.Name, Namespace: p.Namespace}
			e.Spec.NodeName = p.Spec.Binding.NodeIdentity
			e.Spec.TargetRef = p.Spec.TargetRef
			st := &e.Status
			st.MonitorID = "agent-" + e.Spec.NodeName
			st.TrustBinding = binding
			st.EvidenceMode = "real"
			st.CgroupID = "24"
			st.PolicyGeneration = p.Generation
			st.DecisionID = p.Spec.Binding.DecisionID
			st.PodUID = p.Spec.Binding.PodUID
			st.DecisionHash = p.Spec.Derivation.DecisionHash
			st.PolicyHash = p.Spec.Derivation.PolicyHash
			st.AgentIntegrity.ImageDigest = p.Spec.AgentIntegrity.ExpectedImageDigest
			st.AuthorizationState = "revoked"
			ts := metav1.NewTime(now)
			st.RevokedAt = &ts
			switch v {
			case "changed-owner":
				p.Spec.OwnerRequirements.OPADecisionID = "changed"
			case "stripped-owner":
				p.Spec.OwnerRequirements = nil
			case "downgrade":
				p.Spec.Derivation.DerivationVersion = token.GPUProfile
			case "wrong-assignment":
				p.Spec.Derivation.EvidenceHash = strings.Repeat("2", 64)
			case "allow":
				st.AuthorizationState = "authorized"
				st.RevokedAt = nil
			case "unknown":
				st.AuthorizationState = "unknown"
				st.RevokedAt = nil
			case "incomplete":
				st.Conformance = "incomplete"
			case "stale":
				st.LastAuthorizationSync = metav1.NewTime(now.Add(-16 * time.Second))
			case "withdrawn-generation-changed":
				p.Generation++
			}
			sig, err := evidence.SignWith(fixtureP256{key, binding}, st.MonitorID, evidence.PayloadFromObject(e))
			if err != nil {
				t.Fatal(err)
			}
			st.Signature = api.EvidenceSignature{Algorithm: sig.Algorithm, KeyIdentifier: sig.KeyIdentifier, PayloadDigest: sig.PayloadDigest, Signature: sig.SignatureHex, IssuedAt: metav1.NewTime(sig.IssuedAt), ExpiresAt: metav1.NewTime(sig.ExpiresAt)}
			pin := binding
			if v == "bad-binding" {
				pin = strings.Repeat("c", 64)
			}
			if v == "altered-signature" {
				st.Signature.Signature = strings.Repeat("0", 128)
			}
			result := verifyPinned(e, p, nil, &key.PublicKey, pin, now, 15*time.Second, 15*time.Second)
			if result.Valid != (v == "allow" || v == "revoked") || result.AuthorizedAndCompliant != (v == "allow") {
				for _, chk := range result.Checks {
					if !chk.Passed {
						t.Log(chk.Name)
					}
				}
				t.Fatalf("valid=%t positive=%t", result.Valid, result.AuthorizedAndCompliant)
			}
		})
	}
}
