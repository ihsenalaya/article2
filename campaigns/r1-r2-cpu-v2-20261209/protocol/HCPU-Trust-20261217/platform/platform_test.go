package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/go-sev-guest/verify/testdata"
)

func TestSyntheticHCL(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ak := map[string]any{"kid": "HCLAkPub", "kty": "RSA", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "key_ops": []string{"sign"}}
	for _, tc := range []string{"claims-only", "bad-length", "tampered-claims", "boot-off", "wrong-vm", "duplicate-ak", "unsigned-hardware"} {
		t.Run(tc, func(t *testing.T) {
			keys := []any{ak}
			if tc == "duplicate-ak" {
				keys = append(keys, ak)
			}
			claims, _ := json.Marshal(map[string]any{"keys": keys, "vm-configuration": map[string]any{"vmUniqueId": "lab", "secure-boot": tc != "boot-off", "tpm-enabled": true}})
			raw := make([]byte, 1236+len(claims))
			copy(raw, "HCLA")
			for k, v := range map[int]int{4: 2, 8: len(raw), 12: 2, 1216: len(raw) - 1216, 1220: 1, 1224: 2, 1228: 1, 1232: len(claims)} {
				binary.LittleEndian.PutUint32(raw[k:], uint32(v))
			}
			copy(raw[32:], testdata.AttestationBytes)
			digest := sha256.Sum256(claims)
			copy(raw[112:176], make([]byte, 64))
			copy(raw[112:], digest[:])
			copy(raw[1236:], claims)
			vm := "lab"
			switch tc {
			case "tampered-claims":
				raw[1250] ^= 1
			case "bad-length":
				raw[1232] ^= 1
			case "wrong-vm":
				vm = "different"
			case "unsigned-hardware":
				if _, err := HCLKey(raw, testdata.VcekBytes, raw[176:224], "Milan", vm, time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
					t.Fatal("synthetic AK accepted as SNP verified")
				}
				return
			}
			c, _, err := parseHCL(raw)
			if err == nil {
				var pub *rsa.PublicKey
				pub, err = extractAK(c, vm)
				if err == nil && !pub.Equal(&key.PublicKey) {
					t.Fatal("wrong key")
				}
			}
			if (err == nil) != (tc == "claims-only") {
				t.Fatalf("HCL claim check: %v", err)
			}
		})
	}
}

func TestSyntheticGPU(t *testing.T) {
	signing, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	nonce := sha256.Sum256([]byte("lab-only GPU challenge"))
	for _, tc := range []string{"signed-fixture", "wrong-pin", "expired", "stale", "challenge", "wrong-device", "unknown-key", "driver", "firmware", "aggregate", "digest", "OCSP", "RIM", "unverified-report", "debug", "wrong-algorithm", "extra-gpu"} {
		t.Run(tc, func(t *testing.T) {
			pin := GPUPin{&signing.PublicKey, "fixture", "ES384", "fixture-ueid", "lab-driver", "lab-vbios", "lab-model"}
			sign := func(claims jwt.MapClaims) string {
				claims["iss"] = issuer
				claims["iat"] = now.Unix()
				claims["nbf"] = now.Add(-time.Minute).Unix()
				claims["exp"] = now.Add(time.Hour).Unix()
				claims["eat_nonce"] = hex.EncodeToString(nonce[:])
				if tc == "expired" {
					claims["exp"] = now.Add(-time.Second).Unix()
				}
				if tc == "stale" {
					claims["iat"] = now.Add(-time.Minute - time.Second).Unix()
				}
				tok := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
				tok.Header["kid"] = "fixture"
				s, err := tok.SignedString(signing)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			d := jwt.MapClaims{"ueid": pin.UEID, "hwmodel": pin.Model, "x-nvidia-gpu-driver-version": pin.Driver, "x-nvidia-gpu-vbios-version": pin.VBIOS, "dbgstat": "disabled", "secboot": true, "measres": "success"}
			for _, k := range []string{"attestation-report-nonce-match", "attestation-report-signature-verified", "attestation-report-cert-chain-fwid-match", "attestation-report-parsed", "arch-check", "vbios-index-no-conflict"} {
				d["x-nvidia-gpu-"+k] = true
			}
			for _, part := range []string{"attestation-report", "driver-rim", "vbios-rim"} {
				prefix := "x-nvidia-gpu-" + part + "-"
				d[prefix+"cert-chain"] = map[string]string{"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good"}
				if part != "attestation-report" {
					for _, k := range []string{"signature-verified", "version-match", "schema-validated", "measurements-available", "fetched"} {
						d[prefix+k] = true
					}
				}
			}
			n := nonce
			switch tc {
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
				d["x-nvidia-gpu-attestation-report-cert-chain"].(map[string]string)["x-nvidia-cert-ocsp-status"] = "revoked"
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
			overall := sign(jwt.MapClaims{"x-nvidia-overall-att-result": tc != "aggregate", "x-nvidia-ver": "3.0", "submods": mods})
			err := pin.VerifyGPU(overall, device, n[:], now)
			if (err == nil) != (tc == "signed-fixture") {
				t.Fatalf("GPU token check: %v", err)
			}
		})
	}
}
func TestRejectDuplicateKeys(t *testing.T) {
	if uniqueJSON([]byte("{\"keys\":[],\"keys\":[]}")) == nil {
		t.Fatal("duplicate JSON accepted")
	}
}
