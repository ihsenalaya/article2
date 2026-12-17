// Executed in the verifier environment. Input pins must come from an
// independently authenticated source, outside the requesting workload.
// No signing key, TPM handle access, key release, or admission authority.
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	platform "runtimeguard.local/hcpu-platform"
	kjson "sigs.k8s.io/json"
)

// Allocation is the verifier's independent mapping of the attested device
// identity to the assigned GPU and workload. Keep it separate from D and P.
type Allocation struct {
	VM, UEID, GPU, Node, UID, Boot, Container, Cgroup, Name, PodSpecHash, Image, Model, RuntimeClass string
	PID                                                                                              int64
}
type Pins struct {
	Verifier        platform.VerifierFile
	Mapping         Allocation
	Issued, Expires int64
}

func digest(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func (p Pins) validate(at time.Time) error {
	x, m := p.Verifier, p.Mapping
	s := x.Session
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	leaf, e := strconv.ParseUint(m.Cgroup, 10, 64)
	if e != nil || leaf == 0 || strconv.FormatUint(leaf, 10) != m.Cgroup || m.PID <= 0 || m.Name == "" || m.Boot == "" ||
		m.RuntimeClass != "nvidia" || !tr.HashString(m.Container) || !tr.HashString(m.PodSpecHash) || m.VM == "" || m.UEID == "" ||
		x.VM != m.VM || x.UEID != m.UEID || s.Assignment != digest(raw) || s.GPU != m.GPU || s.UID != m.UID || s.Node != m.Node ||
		s.Cgroup != m.Cgroup || s.Image != m.Image || s.Model != m.Model || p.Issued <= 0 || p.Issued > at.Unix() ||
		p.Expires <= at.Unix() || p.Expires-p.Issued > 15 {
		return errors.New("unverified mapping or freshness")
	}
	_, err = s.Challenge()
	return err
}
func strict(raw []byte, target any) error {
	issues, err := kjson.UnmarshalStrict(raw, target)
	if err != nil || len(issues) > 0 {
		return errors.New("ambiguous input")
	}
	return nil
}
func check(raw []byte, expected string, proof []byte, at time.Time) (map[string]any, error) {
	var p Pins
	var b platform.Bundle
	if digest(raw) != expected || strict(raw, &p) != nil || strict(proof, &b) != nil {
		return nil, errors.New("invalid or unpinned evidence")
	}
	if err := p.validate(at); err != nil {
		return nil, err
	}
	x := p.Verifier
	s := x.Session
	challenge, err := s.Challenge()
	if err != nil {
		return nil, err
	}
	ak, err := platform.HCLKey(b.HCL, b.VCEK, x.Measurement, x.Product, x.VM, at)
	if err != nil {
		return nil, errors.New("CPU / AK verification failed")
	}
	if _, err = tr.VerifyTPM(ak, x.PCRComposite, s, b.TPM); err != nil {
		return nil, errors.New("T key certification or quote failed")
	}
	pub, err := x509.ParsePKIXPublicKey(x.GPUKeyDER)
	if err != nil {
		return nil, errors.New("invalid GPU trust anchor")
	}
	gpu := platform.GPUPin{Public: pub, KeyID: x.KeyID, Algorithm: x.Algorithm, UEID: x.UEID, Driver: x.Driver, VBIOS: x.VBIOS, Model: x.Model}
	if err = gpu.VerifyGPU(b.OverallToken, b.DeviceToken, challenge, at); err != nil {
		return nil, errors.New("GPU evidence verification failed")
	}
	cpu, gpuDigest := b.DigestInputs()
	binding, err := s.Binding(b.TPM, cpu, gpuDigest, x.Request)
	if err != nil {
		return nil, err
	}
	// This step precedes the first T. Verify the signed T separately with
	// check-bundle. Do not require a report about an operation before it ran.
	return map[string]any{"Binding": binding, "Challenge": hex.EncodeToString(challenge), "Evidence": digest(proof),
		"Assignment": s.Assignment, "Session": s.ID, "KeyName": s.KeyName, "may_release": false, "hardware_verified": false}, nil
}

func read(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if len(raw) > 1<<20 {
		return nil, errors.New("oversize input")
	}
	return raw, err
}
func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: assignment private-pins pinned-sha256 private-bundle")
		os.Exit(2)
	}
	raw, a := read(os.Args[1])
	proof, b := read(os.Args[3])
	if a != nil || b != nil {
		os.Exit(2)
	}
	out, err := check(raw, os.Args[2], proof, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "verification failed")
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		os.Exit(2)
	}
}
