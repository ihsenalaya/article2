package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSignedProfileV4(t *testing.T) {
	signing, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	nonce := sha256.Sum256([]byte("lab-only GPU challenge"))
	for _, tc := range []string{"signed-fixture", "wrong-pin", "expired", "stale", "challenge", "wrong-device", "unknown-key", "driver", "firmware", "aggregate", "digest", "OCSP", "RIM", "unverified-report", "debug", "wrong-algorithm", "extra-gpu", "v4-as-v3", "unknown-profile", "missing-device-version", "device-version", "OCSP-nonce", "OCSP-response", "missing-driver-schema", "missing-vbios-schema", "mismatch", "opaque", "warning", "nbf-missing", "model", "alg-v4"} {
		t.Run(tc, func(t *testing.T) {
			signing := signing
			pin := GPUPin{&signing.PublicKey, "fixture", "ES384", "fixture-ueid", "lab-driver", "lab-vbios", "lab-model"}
			if tc == "alg-v4" {
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				signing = other
				pin.Public = &signing.PublicKey
				pin.Algorithm = "ES256"
			}
			sign := func(claims jwt.MapClaims) string {
				claims["iss"] = issuer
				claims["iat"] = now.Unix()
				claims["nbf"] = now.Add(-time.Minute).Unix()
				claims["exp"] = now.Add(time.Hour).Unix()
				if tc == "nbf-missing" {
					delete(claims, "nbf")
				}
				claims["eat_nonce"] = hex.EncodeToString(nonce[:])
				if tc == "expired" {
					claims["exp"] = now.Add(-time.Second).Unix()
				}
				if tc == "stale" {
					claims["iat"] = now.Add(-time.Minute - time.Second).Unix()
				}
				method := jwt.SigningMethodES384
				if tc == "alg-v4" {
					method = jwt.SigningMethodES256
				}
				tok := jwt.NewWithClaims(method, claims)
				tok.Header["kid"] = "fixture"
				s, err := tok.SignedString(signing)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			d := jwt.MapClaims{"x-nvidia-gpu-claims-version": "4.0", "ueid": pin.UEID, "hwmodel": pin.Model, "x-nvidia-gpu-driver-version": pin.Driver, "x-nvidia-gpu-vbios-version": pin.VBIOS, "dbgstat": "disabled", "secboot": true, "measres": "success"}
			for _, k := range []string{"attestation-report-nonce-match", "attestation-report-signature-verified", "attestation-report-cert-chain-fwid-match", "attestation-report-parsed", "arch-check", "vbios-index-no-conflict"} {
				d["x-nvidia-gpu-"+k] = true
			}
			for _, part := range []string{"attestation-report", "driver-rim", "vbios-rim"} {
				prefix := "x-nvidia-gpu-" + part + "-"
				d[prefix+"cert-chain"] = map[string]any{"x-nvidia-cert-ocsp-nonce-matches": true, "x-nvidia-cert-ocsp-response-valid": true, "x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good"}
				if part != "attestation-report" {
					for _, k := range []string{"signature-verified", "version-match", "schema-validated", "measurements-available", "fetched"} {
						d[prefix+k] = true
					}
				}
			}
			n := nonce
			version := "4.0"
			switch tc {
			case "v4-as-v3":
				version = "3.0"
			case "unknown-profile":
				version = "4.1"
			case "missing-device-version":
				delete(d, "x-nvidia-gpu-claims-version")
			case "device-version":
				d["x-nvidia-gpu-claims-version"] = "3.0"
			case "OCSP-nonce":
				d["x-nvidia-gpu-vbios-rim-cert-chain"].(map[string]any)["x-nvidia-cert-ocsp-nonce-matches"] = false
			case "OCSP-response":
				delete(d["x-nvidia-gpu-driver-rim-cert-chain"].(map[string]any), "x-nvidia-cert-ocsp-response-valid")
			case "missing-driver-schema":
				delete(d, "x-nvidia-gpu-driver-rim-schema-validated")
			case "missing-vbios-schema":
				delete(d, "x-nvidia-gpu-vbios-rim-schema-validated")
			case "mismatch":
				d["x-nvidia-mismatch-measurement-records"] = []string{"unexpected"}
			case "opaque":
				d["x-nvidia-mismatch-opaque-data-records"] = []string{"unexpected"}
			case "warning":
				d["x-nvidia-attestation-warning"] = "warning"
			case "model":
				pin.Model += "x"
			case "wrong-pin":
				other, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				pin.Public = &other.PublicKey
			case "unknown-key":
				pin.KeyID = "other"
			case "wrong-algorithm":
				pin.Algorithm = "ES256"
			case "challenge":
				n[0] ^= 1
			case "wrong-device":
				pin.UEID += "x"
			case "driver":
				pin.Driver += "x"
			case "firmware":
				pin.VBIOS += "x"
			case "OCSP":
				d["x-nvidia-gpu-attestation-report-cert-chain"].(map[string]any)["x-nvidia-cert-ocsp-status"] = "revoked"
			case "RIM":
				delete(d, "x-nvidia-gpu-vbios-rim-signature-verified")
			case "unverified-report":
				d["x-nvidia-gpu-attestation-report-signature-verified"] = false
			case "debug":
				d["dbgstat"] = "enabled"
			}
			device := sign(d)
			sum := sha256.Sum256([]byte(device))
			if tc == "digest" {
				sum[0] ^= 1
			}
			mods := map[string]any{"GPU-0": []any{"DIGEST", []string{"SHA-256", hex.EncodeToString(sum[:])}}}
			if tc == "extra-gpu" {
				mods["GPU-1"] = mods["GPU-0"]
			}
			overall := sign(jwt.MapClaims{"x-nvidia-overall-att-result": tc != "aggregate", "x-nvidia-ver": version, "submods": mods})
			err := pin.VerifyGPU(overall, device, n[:], now)
			if (err == nil) != (tc == "signed-fixture") {
				t.Fatalf("GPU token check: %v", err)
			}
		})
	}
}
