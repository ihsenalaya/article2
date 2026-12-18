//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	"golang.org/x/sys/unix"
)

func secure(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute input path required")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 1048576 {
		return nil, errors.New("private controller input required")
	}
	return io.ReadAll(io.LimitReader(f, 1048577))
}
func mono() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		panic("CLOCK_MONOTONIC unavailable")
	}
	return ts.Nano()
}
func utc() int64 { return time.Now().Unix() }
func once(path string, body any) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = json.NewEncoder(f).Encode(body); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func run() error {
	path := flag.String("profile", "/run/runtimeguard/e10-benchmark.json", "controller-only profile")
	design := flag.String("plan", "", "absolute frozen benchmark design")
	pin := flag.String("sha256", "", "controller's pinned SHA-256 of design")
	out := flag.String("out", "", "new absolute output directory")
	flag.Parse()
	if os.Geteuid() != 0 || flag.NArg() != 0 || !filepath.IsAbs(*out) || !filepath.IsAbs(*path) || *path == "/run/runtimeguard/e10-signer.json" {
		return errors.New("trusted host controller and distinct benchmark profile required")
	}
	raw, e := secure(*path)
	if e != nil {
		return e
	}
	var c profile
	if e = decode(raw, &c); e != nil {
		return e
	}
	b, e := secure(*design)
	if e != nil {
		return e
	}
	p, e := validate(b, *pin, c, utc())
	if e != nil {
		return e
	}
	// Use a single lock only for the read-only benchmark tool. The controller must
	// independently retire the workload and ensure no competing TPM activity.
	ctl := filepath.Dir(*path)
	info, e := os.Lstat(ctl)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("private profile directory required")
	}
	lock, e := os.OpenFile(filepath.Join(ctl, ".e10-vtpm-cost.lock"), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("concurrent benchmark")
	}
	if e = os.Mkdir(*out, 0700); e != nil {
		return e
	}
	header := map[string]any{"Domain": domain, "Reservation": p.Reservation, "PlanSHA256": *pin, "Expires": c.Expires, "Count": count, "StartedUTC": utc(), "Clock": "CLOCK_MONOTONIC"}
	if e = once(filepath.Join(ctl, ".e10-used-"+*pin), header); e != nil {
		return e
	}
	if e = once(filepath.Join(*out, "reservation.json"), header); e != nil {
		return e
	}
	log, e := os.OpenFile(filepath.Join(*out, "signatures.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer log.Close()
	dev, e := linuxtpm.Open("/dev/tpmrm0")
	if e != nil {
		return e
	}
	defer dev.Close()
	signer, e := tr.Open(dev, c.Pin)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(log)
	if e = measure(p, c, signer, mono, utc, func(r record) error {
		if e := enc.Encode(r); e != nil {
			return e
		}
		if r.Index%25 == 0 || !r.Valid {
			return log.Sync()
		}
		return nil
	}); e != nil {
		return e
	}
	if e = log.Sync(); e != nil {
		return e
	}
	return once(filepath.Join(*out, "finished.json"), map[string]any{"PlanSHA256": *pin, "Count": count, "EndedUTC": utc()})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
