//go:build linux

// Local host helper, for a trusted controller only. No listener or key provisioning.
// Input: one verifier challenge and the committed native spool sequence.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"io"
	"os"
	"path/filepath"
	"regexp"
	e10 "runtimeguard.local/e10"
	"syscall"
	"time"
)

const root = "/var/lib/runtime-guard-agent/h100-reports"
const profile = "/run/runtimeguard/e10-signer.json"

func secure(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 1048576 {
		return nil, errors.New("protected controller file required")
	}
	return io.ReadAll(io.LimitReader(f, 1048577))
}
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
func run() error {
	if os.Geteuid() != 0 || len(os.Args) != 1 {
		return errors.New("protected local controller only")
	}
	var cfg struct {
		Pin        tr.Pin
		Enrollment e10.Enrollment
		Expires    int64
	}
	raw, err := secure(profile)
	if err != nil {
		return err
	}
	if err = decode(raw, &cfg); err != nil {
		return err
	}
	s := cfg.Enrollment.Session
	if cfg.Enrollment.Validate() != nil || cfg.Pin.KeyName != s.KeyName || cfg.Pin.Binding != cfg.Enrollment.Binding || cfg.Pin.Handle < 0x81000000 || cfg.Pin.Handle > 0x81ffffff || !regexp.MustCompile("^[a-f0-9-]{36}$").MatchString(s.UID) {
		return errors.New("invalid enrolled profile")
	}
	var input struct {
		Request        e10.Request
		ReportSequence int64
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil || len(b) > 8192 || decode(b, &input) != nil || input.ReportSequence < 1 || time.Now().Unix() >= cfg.Expires {
		return errors.New("bad request or expired pin")
	}
	dir := filepath.Join(root, s.UID)
	path := filepath.Join(dir, fmt.Sprintf("%020d.published.json", input.ReportSequence))
	report, err := secure(path)
	if err != nil {
		return err
	}
	var item api.RuntimePlacementEvidence
	if json.Unmarshal(report, &item) != nil || item.Status.EvidenceSequence != input.ReportSequence {
		return errors.New("spool sequence")
	}
	dev, err := linuxtpm.Open("/dev/tpmrm0")
	if err != nil {
		return err
	}
	defer dev.Close()
	signer, err := tr.Open(dev, cfg.Pin)
	if err != nil {
		return err
	}
	sig, err := e10.SignRequest(signer, cfg.Enrollment, input.Request, report, time.Now())
	if err != nil {
		return err
	}
	if time.Now().Unix() >= cfg.Expires {
		return errors.New("expired before response")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"signature": sig, "native_sha256": e10.Hash(report)})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
