package platform

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
)

// VerifierFile is supplied independently of the untrusted workload and must
// be pinned as raw bytes. The nonce and request must be verifier-issued.
type VerifierFile struct {
	Session                                      tr.Session
	Request                                      tr.Request
	VM, Product                                  string
	Measurement, PCRComposite                    []byte
	GPUKeyDER                                    []byte
	KeyID, Algorithm, UEID, Driver, VBIOS, Model string
}

func decode(raw []byte, out any) error {
	if err := uniqueJSON(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

// CheckFiles verifies a static snapshot. No trust anchor or time override
// is accepted from bundleBytes.
func CheckFiles(pins []byte, expectedSHA string, bundleBytes []byte, now time.Time) error {
	digest := sha256.Sum256(pins)
	if expectedSHA != hex.EncodeToString(digest[:]) {
		return errors.New("untrusted verifier file")
	}
	var x VerifierFile
	if err := decode(pins, &x); err != nil {
		return err
	}
	pub, err := x509.ParsePKIXPublicKey(x.GPUKeyDER)
	if err != nil {
		return errors.New("invalid GPU verifier key")
	}
	var b Bundle
	if err = decode(bundleBytes, &b); err != nil {
		return err
	}
	cfg := Expected{Session: x.Session, Request: x.Request, VM: x.VM, Product: x.Product, Measurement: x.Measurement, PCRComposite: x.PCRComposite,
		GPU: GPUPin{Public: pub, KeyID: x.KeyID, Algorithm: x.Algorithm, UEID: x.UEID, Driver: x.Driver, VBIOS: x.VBIOS, Model: x.Model}}
	return cfg.CheckSignatures(b, now)
}
