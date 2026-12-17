package evidence

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
)

func TestNoImplicitTPMOrUnsafeInteger(t *testing.T) {
	soft, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Payload{TrustBinding: strings.Repeat("a", 64), MonitorID: "agent"}
	if _, err = SignWith(soft, "agent", p); err == nil {
		t.Fatal("unbound signer accepted")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = SignWith(priv, "agent", p); err == nil {
		t.Fatal("TPM context signed by fallback key")
	}
	p.EvidenceSequence = 1 << 53
	if _, _, err = digestP256(p); err == nil {
		t.Fatal("non-exact JSON integer range")
	}
	p.EvidenceSequence = 1
	if _, _, err = digestP256(p); err != nil {
		t.Fatal(err)
	}
}
