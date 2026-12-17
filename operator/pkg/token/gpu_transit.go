package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"
)

// GPUTransitInput constructs exactly the bytes consumed by Verify. Never
// sign the sorted-key material used separately for canonical hashes.
func GPUTransitInput(raw []byte, now time.Time) (Payload, string, error) {
	var p Payload
	if issues, err := kjson.UnmarshalStrict(raw, &p); err != nil || len(issues) != 0 || p.GPUAccessRequest == nil {
		return Payload{}, "", fmt.Errorf("invalid, missing or ambiguous GPU decision")
	}
	if err := p.ValidateGPU(); err != nil {
		return Payload{}, "", err
	}
	if strings.TrimSpace(p.DecisionID) == "" || strings.TrimSpace(p.DecisionNonce) == "" || p.DecisionEpoch < 1 || p.DecisionVersion < 1 ||
		p.IssuedAt <= 0 || p.IssuedAt > now.Unix() || p.ExpiresAt <= now.Unix() {
		return Payload{}, "", fmt.Errorf("incomplete or stale signed context")
	}
	data, err := json.Marshal(p)
	if err != nil {
		return Payload{}, "", err
	}
	return p, base64.StdEncoding.EncodeToString(data), nil
}

// AssembleGPU checks the expected version and real Ed25519 signature
// against the caller's independent public key before emitting an annotation.
func AssembleGPU(p Payload, reply string, version int, pub ed25519.PublicKey) (Token, error) {
	fields := strings.Split(reply, ":")
	if p.GPUAccessRequest == nil || version < 1 || len(fields) != 3 || (fields[0] != "vault" && fields[0] != "openbao") ||
		fields[1] != "v"+strconv.Itoa(version) {
		return Token{}, fmt.Errorf("unexpected GPU signing response or key version")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(raw) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(raw) != fields[2] {
		return Token{}, fmt.Errorf("invalid Ed25519 response encoding")
	}
	tok := Token{Payload: p, Signature: hex.EncodeToString(raw)}
	if err := Verify(pub, tok); err != nil {
		return Token{}, err
	}
	return tok, nil
}
