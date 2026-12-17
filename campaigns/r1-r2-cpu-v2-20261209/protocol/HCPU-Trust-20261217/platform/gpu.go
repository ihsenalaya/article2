package platform

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuer = "https://nras.attestation.nvidia.com"

// GPUPin comes from a separately trusted verifier. Never take the key, expected
// UEID or algorithm from the token or requesting Pod. A UEID is not a GPU UUID.
type GPUPin struct {
	Public                                       crypto.PublicKey
	KeyID, Algorithm, UEID, Driver, VBIOS, Model string
}

func (p GPUPin) read(compact, nonce string, now time.Time) (jwt.MapClaims, error) {
	switch key := p.Public.(type) {
	case *ecdsa.PublicKey:
		if key == nil || !((key.Curve == elliptic.P384() && p.Algorithm == "ES384") || (key.Curve == elliptic.P256() && p.Algorithm == "ES256")) {
			return nil, errors.New("EC pin")
		}
	case *rsa.PublicKey:
		if key == nil || key.N == nil || key.N.BitLen() < 2048 || key.E != 65537 || (p.Algorithm != "RS256" && p.Algorithm != "PS384") {
			return nil, errors.New("RSA pin")
		}
	default:
		return nil, errors.New("unsupported key")
	}
	if len(compact) > 1<<20 {
		return nil, errors.New("JWT too large")
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, errors.New("JWT format")
	}
	for _, v := range parts[:2] {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
		if err != nil || uniqueJSON(raw) != nil {
			return nil, errors.New("ambiguous token")
		}
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(compact, claims, func(t *jwt.Token) (any, error) {
		if p.KeyID == "" || t.Header["kid"] != p.KeyID || t.Header["crit"] != nil {
			return nil, errors.New("unknown signing key or critical extension")
		}
		return p.Public, nil
	}, jwt.WithValidMethods([]string{p.Algorithm}), jwt.WithIssuer(issuer), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }), jwt.WithStrictDecoding())
	if err != nil || !token.Valid {
		return nil, errors.New("JWT verification failed")
	}
	issued, err := claims.GetIssuedAt()
	if err != nil || issued == nil || now.Sub(issued.Time) > 60*time.Second || claims["eat_nonce"] != nonce {
		return nil, errors.New("JWT stale or wrong challenge")
	}
	return claims, nil
}

// VerifyGPU checks one signed, single-device v3 or v4 profile offline. It cannot
// establish physical allocation, CC mode or readiness on its own.
func (p GPUPin) VerifyGPU(overall, device string, challenge []byte, now time.Time) error {
	if len(challenge) != 32 || now.IsZero() || p.UEID == "" || p.Model == "" || p.Driver == "" || p.VBIOS == "" {
		return errors.New("missing external pin")
	}
	nonce := hex.EncodeToString(challenge)
	top, err := p.read(overall, nonce, now)
	if err != nil {
		return err
	}
	d, err := p.read(device, nonce, now)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(device))
	want, _ := json.Marshal(map[string]any{"GPU-0": []any{"DIGEST", []string{"SHA-256", hex.EncodeToString(digest[:])}}})
	got, _ := json.Marshal(top["submods"])
	if string(want) != string(got) || top["x-nvidia-overall-att-result"] != true {
		return errors.New("wrong aggregate verdict or device token digest")
	}
	// Select only by the signed aggregate, after checking the device digest.
	// Keep the two wire formats disjoint. Never retry a failed v4 check as v3.
	switch top["x-nvidia-ver"] {
	case "3.0":
		if v, present := d["x-nvidia-gpu-claims-version"]; present && v != "3.0" {
			return errors.New("inconsistent legacy GPU profile")
		}
	case "4.0":
		if p.Algorithm != "ES384" || d["x-nvidia-gpu-claims-version"] != "4.0" ||
			d["x-nvidia-mismatch-measurement-records"] != nil || d["x-nvidia-mismatch-opaque-data-records"] != nil ||
			top["x-nvidia-attestation-warning"] != nil {
			return errors.New("unexpected GPU v4 signing or claims profile")
		}
		for _, token := range []jwt.MapClaims{top, d} {
			nbf, err := token.GetNotBefore()
			if err != nil || nbf == nil || nbf.Time.After(now) {
				return errors.New("missing or invalid GPU validity boundary")
			}
		}
	default:
		return errors.New("unsupported signed GPU profile")
	}
	if d["ueid"] != p.UEID || d["hwmodel"] != p.Model || d["x-nvidia-gpu-driver-version"] != p.Driver || d["x-nvidia-gpu-vbios-version"] != p.VBIOS ||
		d["dbgstat"] != "disabled" || d["secboot"] != true || d["measres"] != "success" || d["x-nvidia-attestation-warning"] != nil {
		return errors.New("unexpected GPU identity, versions or state")
	}
	for _, k := range []string{"attestation-report-nonce-match", "attestation-report-signature-verified", "attestation-report-cert-chain-fwid-match", "attestation-report-parsed", "arch-check", "vbios-index-no-conflict"} {
		if d["x-nvidia-gpu-"+k] != true {
			return errors.New("missing GPU verification: " + k)
		}
	}
	for _, part := range []string{"attestation-report", "driver-rim", "vbios-rim"} {
		prefix := "x-nvidia-gpu-" + part + "-"
		chain, ok := d[prefix+"cert-chain"].(map[string]any)
		if !ok || chain["x-nvidia-cert-status"] != "valid" || chain["x-nvidia-cert-ocsp-status"] != "good" {
			return errors.New("unverified certificate chain: " + part)
		}
		if top["x-nvidia-ver"] == "4.0" &&
			(chain["x-nvidia-cert-ocsp-nonce-matches"] != true || chain["x-nvidia-cert-ocsp-response-valid"] != true) {
			return errors.New("incomplete GPU v4 OCSP evidence: " + part)
		}
		if part != "attestation-report" {
			for _, k := range []string{"signature-verified", "version-match", "schema-validated", "measurements-available", "fetched"} {
				if d[prefix+k] != true {
					return errors.New("missing reference integrity check: " + part + " " + k)
				}
			}
		}
	}
	return nil
}
