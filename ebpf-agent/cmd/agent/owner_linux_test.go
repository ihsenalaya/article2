package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

// Ephemeral software signer tests the receipt format only, never hardware.
type receiptTestKey struct{ *ecdsa.PrivateKey }

func (k receiptTestKey) Sign(_ io.Reader, hash []byte, opts crypto.SignerOpts) ([]byte, error) {
	r, s, e := ecdsa.Sign(rand.Reader, k.PrivateKey, hash)
	if e != nil {
		return nil, e
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}
func TestOwnerDenialReceipt(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("a", 64)
	pin := tpmtrust.Pin{UID: "uid", Node: "node", Generation: 1, Decision: h, Policy: h, Binding: h, Cgroup: "31", Challenge: h, Recipient: h, KeyName: "test"}
	a := api.AttestationStatus{Reason: "GPUProofMissing", PodUID: pin.UID, Generation: 1, Session: "s", DecisionHash: h, PolicyHash: h, CgroupID: "31", ChallengeSHA256: h, VerdictSHA256: h}
	raw, e := denialReceipt(&a, "node", pin, time.Now(), receiptTestKey{key})
	if e != nil {
		t.Fatal(e)
	}
	var got receipt
	if e = json.Unmarshal(raw, &got); e != nil {
		t.Fatal(e)
	}
	sig, e := hex.DecodeString(got.Signature)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(append([]byte(denialDomain), got.Body...))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("unverifiable denial")
	}
	for _, tc := range []string{"allowed", "unrelated", "wrong challenge"} {
		b := a
		switch tc {
		case "allowed":
			b.Allowed = true
		case "unrelated":
			b.PodUID = "new"
		case "wrong challenge":
			b.ChallengeSHA256 = strings.Repeat("b", 64)
		}
		if _, e = denialReceipt(&b, "node", pin, time.Now(), receiptTestKey{key}); e == nil {
			t.Fatalf("signed %s", tc)
		}
	}
}
