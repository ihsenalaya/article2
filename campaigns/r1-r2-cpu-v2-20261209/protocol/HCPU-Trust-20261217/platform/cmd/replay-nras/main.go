// Command replay-nras is a historical regression test. It cannot authorize workloads.
package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	platform "runtimeguard.local/hcpu-platform"
)

type sample struct {
	Overall, Device, KeyID, Nonce, UEID, Model, Driver, VBIOS string
	DER                                                       []byte
	ReceivedMS                                                int64
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("one private replay fixture is required")
	}
	var s sample
	raw, err := os.ReadFile(os.Args[1])
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &s) != nil {
		return fmt.Errorf("invalid input")
	}
	key, err := x509.ParsePKIXPublicKey(s.DER)
	if err != nil {
		return fmt.Errorf("invalid verifier key")
	}
	nonce, err := hex.DecodeString(s.Nonce)
	if err != nil || len(nonce) != 32 {
		return fmt.Errorf("invalid nonce")
	}
	pin := platform.GPUPin{Public: key, KeyID: s.KeyID, Algorithm: "ES384", UEID: s.UEID, Model: s.Model, Driver: s.Driver, VBIOS: s.VBIOS}
	at := time.UnixMilli(s.ReceivedMS)
	if err := pin.VerifyGPU(s.Overall, s.Device, nonce, at); err != nil {
		return err
	}
	wrong := append([]byte(nil), nonce...)
	wrong[0] ^= 1
	cases := []struct {
		name, overall, device string
		challenge             []byte
		when                  time.Time
	}{
		{"wrong_challenge", s.Overall, s.Device, wrong, at},
		{"stale_after_61_seconds", s.Overall, s.Device, nonce, at.Add(61 * time.Second)},
		{"damaged_overall_signature", s.Overall + "x", s.Device, nonce, at},
		{"damaged_device_signature", s.Overall, s.Device + "x", nonce, at},
	}
	rejected := make([]string, 0, len(cases))
	for _, c := range cases {
		if pin.VerifyGPU(c.overall, c.device, c.challenge, c.when) == nil {
			return fmt.Errorf("negative control accepted")
		}
		rejected = append(rejected, c.name)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"profile_consistent_at_receipt": true, "rejected": rejected, "hardware_verified": false, "historical_only": true, "may_release": false, "may_start": false})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
