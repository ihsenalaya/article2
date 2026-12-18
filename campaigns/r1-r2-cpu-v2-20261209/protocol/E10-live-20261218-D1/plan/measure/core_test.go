package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixture struct {
	k     *ecdsa.PrivateKey
	calls int
}

func (s *fixture) Public() crypto.PublicKey { return &s.k.PublicKey }
func (s *fixture) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	s.calls++
	a, b, err := ecdsa.Sign(r, s.k, d)
	if err != nil {
		return nil, err
	}
	n := s.k.Params().N
	if b.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		b.Sub(n, b)
	}
	return append(a.FillBytes(make([]byte, 32)), b.FillBytes(make([]byte, 32))...), nil
}
func design(t *testing.T) (plan, profile, *fixture) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := plan{Domain: domain, Reservation: "SOFTWARE-TEST", Point: hex.EncodeToString(elliptic.Marshal(elliptic.P256(), k.X, k.Y))}
	for i := 0; i < count; i++ {
		v := make([]byte, 32)
		_, err = rand.Read(v)
		if err != nil {
			t.Fatal(err)
		}
		p.Nonces = append(p.Nonces, hex.EncodeToString(v))
	}
	h := strings.Repeat("a", 64)
	c := profile{Purpose: purpose, PlanSHA256: sha(encoded(p)), Expires: 1200, Pin: tr.Pin{KeyName: "000b" + h, Binding: h, Composite: h, Decision: h, Policy: h, Generation: 1, Node: "n", UID: "u", Cgroup: "1", Handle: 0x81000001}}
	return p, c, &fixture{k, 0}
}
func encoded(p any) []byte { raw, _ := json.Marshal(p); return append(raw, '\n') }
func TestDesign(t *testing.T) {
	p, c, _ := design(t)
	if _, err := validate(encoded(p), c.PlanSHA256, c, 1000); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		q := p
		q.Nonces = append([]string{}, p.Nonces...)
		d := c
		switch i {
		case 0:
			q.Nonces[999] = q.Nonces[0]
		case 1:
			q.Domain = "wrong"
		case 2:
			q.Nonces = q.Nonces[:999]
		case 3:
			d.Purpose = "production"
		case 4:
			d.Expires = 1000
		case 5:
			d.Expires = 1301
		}
		d.PlanSHA256 = sha(encoded(q))
		if _, err := validate(encoded(q), d.PlanSHA256, d, 1000); err == nil {
			t.Fatal("accepted invalid design", i)
		}
	}
}
func TestWrongPointAndExpiry(t *testing.T) {
	p, c, f := design(t)
	other, _, _ := design(t)
	emit := func(r record) error { return nil }
	fixed := func() int64 { return 1000 }
	expired := func() int64 { return 1200 }
	if measure(other, c, f, fixed, fixed, emit) == nil || measure(p, c, f, fixed, expired, emit) == nil || f.calls != 0 {
		t.Fatal("attempted signing")
	}
	if measure(p, c, f, fixed, fixed, emit) == nil || f.calls != 1 {
		t.Fatal("did not stop after bad clock")
	}
}
func TestSyntheticBenchmark(t *testing.T) {
	p, c, f := design(t)
	i := int64(100000)
	mono := func() int64 { i += 100; return i }
	fixed := func() int64 { return 1000 }
	var rows []byte
	err := measure(p, c, f, mono, fixed, func(r record) error { rows = append(rows, encoded(r)...); return nil })
	if err != nil || f.calls != 1000 {
		t.Fatal(err)
	}
	if folder := os.Getenv("E10_COST_FIXTURE"); folder != "" {
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{
			"bench.json": encoded(p), "signatures.jsonl": rows,
			"reservation.json": encoded(map[string]any{"Domain": domain, "Reservation": p.Reservation, "PlanSHA256": c.PlanSHA256, "Count": count, "StartedUTC": 1000, "Clock": "CLOCK_MONOTONIC", "Expires": 1200}),
			"finished.json":    encoded(map[string]any{"PlanSHA256": c.PlanSHA256, "Count": count, "EndedUTC": 1001}),
		} {
			if err := os.WriteFile(filepath.Join(folder, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
