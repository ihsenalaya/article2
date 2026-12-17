package main

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
)

type evidenceSource func() (crypto.Signer, error)

// The pin is a request-specific read-only projection of independent verifier
// state. Its parent directory must be protected. It is not a pod-selected key.
func readPin(path string) (tpmtrust.Pin, error) {
	var pin tpmtrust.Pin
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return pin, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 8192 {
		return pin, errors.New("require a root-owned, non-writable-by-others TPM pin")
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return pin, errors.New("invalid TPM pin file")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&pin) != nil || dec.Decode(&struct{}{}) != io.EOF || pin.Handle>>24 != 0x81 {
		return pin, errors.New("require one pin with a persistent TPM handle")
	}
	return pin, nil
}
func selectEvidenceSource(dir, keyHex, pinPath string) (evidenceSource, func() error, error) {
	if pinPath == "" {
		k, err := selectSigningKey(dir, keyHex)
		if err != nil {
			return nil, nil, err
		}
		return func() (crypto.Signer, error) { return k, nil }, func() error { return nil }, nil
	}
	if keyHex != "" || dir != "" || pinPath[0] != '/' {
		return nil, nil, errors.New("TPM mode requires an absolute pin path and excludes software keys")
	}
	dev, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		return nil, nil, err
	}
	return func() (crypto.Signer, error) {
		p, err := readPin(pinPath)
		if err != nil {
			return nil, err
		}
		return tpmtrust.Open(dev, p)
	}, dev.Close, nil
}
