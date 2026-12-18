// The only message type in this binary is a precommitted benchmark challenge.
// Signatures produced here cannot serve as T reports or key requests.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	"io"
	"regexp"
)

const count = 1000
const domain = "RuntimeGuard/E10/vTPM-cost/v1"
const purpose = "E10-vTPM-supplement"

type plan struct {
	Domain, Reservation, Point string
	Nonces                     []string
}
type profile struct {
	Purpose, PlanSHA256 string
	Expires             int64
	Pin                 tr.Pin
}
type record struct {
	Index                                                            int
	Domain, Reservation, PlanSHA256, Binding, KeyName, Nonce, Digest string
	StartNS, EndNS, ElapsedNS                                        int64
	Signature                                                        string
	Valid                                                            bool
}

func sha(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func decode(raw []byte, target any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
func validate(raw []byte, pin string, c profile, now int64) (plan, error) {
	var p plan
	if sha(raw) != pin || pin != c.PlanSHA256 || !tr.HashString(pin) || c.Purpose != purpose || c.Expires <= now || c.Expires > now+300 {
		return p, errors.New("invalid supplement scope, commitment or expiry")
	}
	if err := decode(raw, &p); err != nil {
		return p, err
	}
	b, err := json.Marshal(p)
	if err != nil || !bytes.Equal(append(b, '\n'), raw) {
		return p, errors.New("noncanonical plan")
	}
	if p.Domain != domain || len(p.Nonces) != count || !regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$").MatchString(p.Reservation) {
		return p, errors.New("bad benchmark design")
	}
	point, err := hex.DecodeString(p.Point)
	if err != nil || hex.EncodeToString(point) != p.Point {
		return p, errors.New("key encoding")
	}
	x, _ := elliptic.Unmarshal(elliptic.P256(), point)
	if x == nil {
		return p, errors.New("not an uncompressed P-256 point")
	}
	seen := map[string]bool{}
	for _, v := range p.Nonces {
		if !tr.HashString(v) || seen[v] {
			return p, errors.New("invalid or duplicate challenge")
		}
		seen[v] = true
	}
	k := c.Pin
	if k.Handle < 0x81000000 || k.Handle > 0x81ffffff || !regexp.MustCompile("^000b[0-9a-f]{64}$").MatchString(k.KeyName) || !tr.HashString(k.Binding) || !tr.HashString(k.Composite) || !tr.HashString(k.Decision) || !tr.HashString(k.Policy) || k.Generation <= 0 || k.Node == "" || k.UID == "" || k.Cgroup == "" || k.Cgroup == "0" {
		return p, errors.New("incomplete verified key profile")
	}
	return p, nil
}
func challenge(c profile, index int, nonce string) [32]byte {
	msg := []byte(domain + "\x00")
	for _, s := range []string{c.PlanSHA256, c.Pin.KeyName, c.Pin.Binding, nonce} {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(err)
		}
		msg = append(msg, b...)
	}
	msg = binary.BigEndian.AppendUint32(msg, uint32(index))
	return sha256.Sum256(msg)
}

// start/end bracket exactly the existing TPM signer's Sign method. This includes
// the PCR-policy session, command, built-in verification and TPM session close.
func measure(p plan, c profile, signer crypto.Signer, mono func() int64, utc func() int64, emit func(record) error) error {
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || hex.EncodeToString(elliptic.Marshal(pub.Curve, pub.X, pub.Y)) != p.Point {
		return errors.New("certified public point mismatch")
	}
	var prior int64
	for i, n := range p.Nonces {
		if utc() >= c.Expires {
			return fmt.Errorf("expired before slot %d", i+1)
		}
		h := challenge(c, i+1, n)
		t0 := mono()
		sig, err := signer.Sign(rand.Reader, h[:], crypto.SHA256)
		t1 := mono()
		valid := err == nil && len(sig) == 64 && t0 >= prior && t1 > t0 && utc() < c.Expires
		row := record{i + 1, p.Domain, p.Reservation, c.PlanSHA256, c.Pin.Binding, c.Pin.KeyName, n, hex.EncodeToString(h[:]), t0, t1, t1 - t0, hex.EncodeToString(sig), valid}
		if writeErr := emit(row); writeErr != nil {
			return writeErr
		}
		if !valid {
			return fmt.Errorf("signing, clock or expiry failure at %d", i+1)
		}
		prior = t1
	}
	return nil
}
