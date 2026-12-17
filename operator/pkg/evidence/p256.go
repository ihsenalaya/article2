package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	platformcrypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
)

const AlgorithmP256 = "ecdsa-p256-sha256"

// BoundSigner signs a domain-separated digest without exporting private material.
// A binding must be supplied by an independent verifier, never derived from T itself.
type BoundSigner interface {
	crypto.Signer
	Bind(Payload) (string, error)
}

func digestP256(p Payload) ([32]byte, string, error) {
	var zero [32]byte
	b, err := hex.DecodeString(p.TrustBinding)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != p.TrustBinding || (p.SchemaVersion != "" && p.SchemaVersion != SchemaVersion) {
		return zero, "", errors.New("invalid trust binding or schema")
	}
	// The shared canonicalizer round-trips JSON numbers via float64.
	// Fail closed on unsafe integer values without changing historical Ed25519 bytes.
	for _, n := range []int64{p.PolicyGeneration, p.EvidenceSequence, p.DropCount, p.EventsDroppedSinceLastEvidence, p.LastHeartbeat, p.RevokedAtUnix, p.LastAuthorizationSyncUnix, p.IssuedAt, p.ExpiresAt, p.Behavior.ExecAllowed, p.Behavior.ExecDenied, p.Behavior.FileOpenAllowed, p.Behavior.FileOpenDenied, p.Behavior.ConnectAllowed, p.Behavior.ConnectDenied, p.Behavior.DeviceAccessAllowed, p.Behavior.DeviceAccessDenied} {
		if n < 0 || n > 1<<53-1 {
			return zero, "", errors.New("integer outside safe canonical range")
		}
	}
	p.SchemaVersion = SchemaVersion
	raw, err := platformcrypto.CanonicalJSON(p)
	if err != nil {
		return zero, "", err
	}
	return sha256.Sum256(append([]byte("RuntimeGuard/T/P256/v1\x00"), raw...)), platformcrypto.SHA256Hex(raw), nil
}

func SignWith(signer crypto.Signer, id string, p Payload) (Signature, error) {
	if k, ok := signer.(ed25519.PrivateKey); ok {
		return Sign(k, id, p)
	}
	b, ok := signer.(BoundSigner)
	if !ok {
		return Signature{}, errors.New("expected a bound P-256 signer")
	}
	expected, err := b.Bind(p)
	if err != nil || expected != p.TrustBinding {
		return Signature{}, errors.New("unexpected signing context")
	}
	digest, hash, err := digestP256(p)
	if err != nil {
		return Signature{}, err
	}
	raw, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return Signature{}, err
	}
	sig := Signature{Algorithm: AlgorithmP256, KeyIdentifier: id, PayloadDigest: hash, SignatureHex: hex.EncodeToString(raw), IssuedAt: time.Unix(p.IssuedAt, 0).UTC(), ExpiresAt: time.Unix(p.ExpiresAt, 0).UTC()}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return Signature{}, errors.New("unexpected signer public key")
	}
	if err = VerifyP256(pub, expected, p, sig); err != nil {
		return Signature{}, err
	}
	return sig, nil
}

// VerifyP256 validates T against an independent pin. A valid signature alone
// cannot establish the platform provenance of the key or authorize a release.
func VerifyP256(pub *ecdsa.PublicKey, expected string, p Payload, s Signature) error {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) ||
		expected == "" || p.TrustBinding != expected || s.Algorithm != AlgorithmP256 || s.KeyIdentifier == "" || s.KeyIdentifier != p.MonitorID {
		return errors.New("wrong key, context, algorithm or monitor")
	}
	d, h, err := digestP256(p)
	if err != nil || h != s.PayloadDigest {
		return errors.New("invalid signed payload digest")
	}
	raw, err := hex.DecodeString(s.SignatureHex)
	if err != nil || len(raw) != 64 || hex.EncodeToString(raw) != s.SignatureHex {
		return errors.New("invalid P-256 encoding")
	}
	r, t := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	if t.Cmp(new(big.Int).Rsh(new(big.Int).Set(pub.Params().N), 1)) > 0 || !ecdsa.Verify(pub, d[:], r, t) {
		return errors.New("invalid P-256 signature")
	}
	return nil
}
