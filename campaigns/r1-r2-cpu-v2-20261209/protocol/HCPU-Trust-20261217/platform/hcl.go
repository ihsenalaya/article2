package platform

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/google/go-sev-guest/abi"
)

// uniqueJSON rejects duplicate fields, trailing values and excessive nesting.
// Used before interpreting signed claim sets.
func uniqueJSON(raw []byte) error {
	if len(raw) == 0 || len(raw) > 1048576 {
		return errors.New("invalid JSON size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return errors.New("nesting limit")
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		names := map[string]bool{}
		for d.More() {
			if delim == '{' {
				key, e := d.Token()
				if e != nil {
					return e
				}
				k, ok := key.(string)
				if !ok || names[k] {
					return errors.New("ambiguous JSON member")
				}
				names[k] = true
			}
			if err = value(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func parseHCL(raw []byte) ([]byte, []byte, error) {
	if len(raw) < 1236 || len(raw) > 1<<20 {
		return nil, nil, errors.New("bad HCL size")
	}
	word := func(i int) int { return int(binary.LittleEndian.Uint32(raw[i : i+4])) }
	if string(raw[:4]) != "HCLA" || word(4) != 2 || word(8) != len(raw) || word(12) != 2 || word(1216) != len(raw)-1216 || word(1220) != 1 || word(1224) != 2 || word(1232) != len(raw)-1236 {
		return nil, nil, errors.New("unsupported HCL header or runtime lengths")
	}
	claims := raw[1236:]
	data := make([]byte, 64)
	switch word(1228) {
	case 1:
		h := sha256.Sum256(claims)
		copy(data, h[:])
	case 2:
		h := sha512.Sum384(claims)
		copy(data, h[:])
	case 3:
		h := sha512.Sum512(claims)
		copy(data, h[:])
	default:
		return nil, nil, errors.New("unknown runtime hash")
	}
	if !bytes.Equal(raw[32+80:32+144], data) {
		return nil, nil, errors.New("claims not bound to report")
	}
	return claims, data, nil
}

func extractAK(claims []byte, vm string) (*rsa.PublicKey, error) {
	if err := uniqueJSON(claims); err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	var config map[string]any
	var keys []map[string]any
	if json.Unmarshal(claims, &obj) != nil || json.Unmarshal(obj["vm-configuration"], &config) != nil || json.Unmarshal(obj["keys"], &keys) != nil || vm == "" || config["vmUniqueId"] != vm || config["secure-boot"] != true || config["tpm-enabled"] != true {
		return nil, errors.New("wrong VM, Secure Boot or vTPM")
	}
	var ak *rsa.PublicKey
	for _, jwk := range keys {
		if jwk["kid"] != "HCLAkPub" {
			continue
		}
		ops, _ := jwk["key_ops"].([]any)
		encoded, _ := jwk["n"].(string)
		n, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if ak != nil || jwk["kty"] != "RSA" || jwk["e"] != "AQAB" || len(ops) != 1 || ops[0] != "sign" || err != nil || (len(n) != 256 && len(n) != 384 && len(n) != 512) || n[0]&128 == 0 || n[len(n)-1]&1 != 1 {
			return nil, errors.New("ambiguous or invalid HCL AK")
		}
		ak = &rsa.PublicKey{E: 65537, N: new(big.Int).SetBytes(n)}
	}
	if ak == nil {
		return nil, errors.New("missing AK")
	}
	return ak, nil
}

// HCLKey validates an exact HCLA v2 byte slice and extracts the bound AK.
// The caller must enforce TCB policy, revocation, fresh TPM quote and platform
// identity separately. This function never contacts an endorsement service.
func HCLKey(raw, vcek, measurement []byte, product, vm string, at time.Time) (*rsa.PublicKey, error) {
	claims, data, err := parseHCL(raw)
	if err != nil {
		return nil, err
	}
	report := raw[32:1216]
	if err = VerifySNPSignature(report, vcek, data, product, at); err != nil {
		return nil, fmt.Errorf("SEV-SNP: %w", err)
	}
	parsed, err := abi.ReportToProto(report)
	if err != nil {
		return nil, err
	}
	policy, err := abi.ParseSnpPolicy(parsed.Policy)
	if err != nil || policy.Debug || policy.MigrateMA || len(measurement) != 48 || !bytes.Equal(measurement, parsed.Measurement) {
		return nil, errors.New("unapproved launch measurement or guest policy")
	}
	return extractAK(claims, vm)
}
