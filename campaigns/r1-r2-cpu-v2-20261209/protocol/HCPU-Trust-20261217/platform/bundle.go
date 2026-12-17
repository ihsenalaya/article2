package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
)

// Expected is verifier-owned state. It must not be deserialized from the
// workload bundle. A GPU UEID, a UUID, and an allocation are distinct facts.
type Expected struct {
	Session                   tr.Session
	Request                   tr.Request
	VM, Product               string
	Measurement, PCRComposite []byte
	GPU                       GPUPin
}
type Bundle struct {
	HCL, VCEK                 []byte
	OverallToken, DeviceToken string
	TPM                       tr.Proof
	T                         api.RuntimePlacementEvidence
}

func fingerprint(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}

// DigestInputs is used before T is signed. It hashes the original evidence,
// with explicit encoding and ordering, not a reconstruction of its claims.
func (b Bundle) DigestInputs() (string, string) {
	return fingerprint([][]byte{b.HCL, b.VCEK}), fingerprint([]string{b.OverallToken, b.DeviceToken})
}

// CheckSignatures connects the independent signature checks. A successful
// result is only a consistency check. It cannot certify GPU assignment,
// vendor revocation status, D/P derivation or the one-time release ledger.
// It deliberately has no release or hardware-approval API.
func (x Expected) CheckSignatures(b Bundle, at time.Time) error {
	nonce, err := x.Session.Challenge()
	if err != nil {
		return err
	}
	ak, err := HCLKey(b.HCL, b.VCEK, x.Measurement, x.Product, x.VM, at)
	if err != nil {
		return fmt.Errorf("CPU to AK: %w", err)
	}
	key, err := tr.VerifyTPM(ak, x.PCRComposite, x.Session, b.TPM)
	if err != nil {
		return fmt.Errorf("AK to T: %w", err)
	}
	if err = x.GPU.VerifyGPU(b.OverallToken, b.DeviceToken, nonce, at); err != nil {
		return fmt.Errorf("GPU: %w", err)
	}
	cpu, gpu := b.DigestInputs()
	binding, err := x.Session.Binding(b.TPM, cpu, gpu, x.Request)
	if err != nil {
		return err
	}
	p := evidence.PayloadFromObject(&b.T)
	s := x.Session
	if p.NodeName != s.Node || p.PodUID != s.UID || p.CgroupID != s.Cgroup || p.DecisionHash != s.Decision || p.PolicyHash != s.Policy || p.PolicyGeneration != s.Generation || p.EvidenceSequence != x.Request.Sequence {
		return errors.New("T identity or sequence mismatch")
	}
	if p.IssuedAt > at.Unix() || at.Unix()-p.IssuedAt > 15 || p.ExpiresAt < at.Unix() {
		return errors.New("stale T")
	}
	return evidence.VerifyP256(key, binding, p, evidence.SignatureFromObject(&b.T))
}
