package main

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

// This receipt records the agent decision, never a successful T, a joint
// attestation or an independent observation of a non-executed program.
const denialDomain = "RuntimeGuard/owner-denial/v1\x00"

type denial struct {
	Attestation   api.AttestationStatus
	Issued        int64
	Node, KeyName string
}
type receipt struct {
	Body      json.RawMessage
	Signature string
}

func denialReceipt(a *api.AttestationStatus, node string, pin tpmtrust.Pin, now time.Time, key crypto.Signer) ([]byte, error) {
	if a == nil || a.Allowed || a.Reason == "" || a.Reason == "Approved" ||
		pin.UID != a.PodUID || node != pin.Node || pin.Cgroup != a.CgroupID || pin.Generation != a.Generation ||
		pin.Decision != a.DecisionHash || pin.Policy != a.PolicyHash || pin.Challenge != a.ChallengeSHA256 ||
		!tpmtrust.HashString(a.VerdictSHA256) || !tpmtrust.HashString(pin.Challenge) || !tpmtrust.HashString(pin.Recipient) {
		return nil, errors.New("owner denial pin mismatch")
	}
	raw, err := json.Marshal(denial{*a, now.Unix(), node, pin.KeyName})
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(append([]byte(denialDomain), raw...))
	sig, err := key.Sign(rand.Reader, hash[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if len(sig) != 64 {
		return nil, errors.New("bad TPM signature length")
	}
	return json.Marshal(receipt{raw, hex.EncodeToString(sig)})
}

// Use an independent TPM resource-manager connection. The report signer may
// be active concurrently, and the denial is needed before a T can exist.
func (g *gpuSource) signDenial(a *api.AttestationStatus, node string) error {
	pin, err := readPin(g.tpm)
	if err != nil {
		return err
	}
	dev, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		return err
	}
	defer dev.Close()
	key, err := tpmtrust.Open(dev, pin)
	if err != nil {
		return err
	}
	raw, err := denialReceipt(a, node, pin, time.Now(), key)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("RG_OWNER_DENIAL_V1 %s\n", raw)
	return err
}
