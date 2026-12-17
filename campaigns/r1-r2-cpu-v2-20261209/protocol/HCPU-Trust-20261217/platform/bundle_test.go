package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	"strings"
	"testing"
	"time"
)

func TestNoTrustFromPartialBundle(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h := strings.Repeat("a", 64)
	s := tr.Session{ID: "test", Nonce: h, Decision: h, Policy: h, Node: "n", UID: "u", Cgroup: "2", Generation: 1, KeyName: "000b" + h, Recipient: h, GPU: "g", Assignment: h, Image: h, Model: h}
	pins, err := json.Marshal(VerifierFile{GPUKeyDER: der, Session: s})
	if err != nil {
		t.Fatal(err)
	}
	ps := sha256.Sum256(pins)
	pin := hex.EncodeToString(ps[:])
	if err = CheckFiles(pins, h, []byte("{}"), time.Now()); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatal("pin not checked")
	}
	if err = CheckFiles(pins, pin, []byte("{}"), time.Now()); err == nil || !strings.Contains(err.Error(), "CPU to AK") {
		t.Fatalf("missing CPU proof: %v", err)
	}
	if err = CheckFiles(pins, pin, []byte("{\"HardwareVerified\":true}"), time.Now()); err == nil {
		t.Fatal("unexpected claim")
	}
	b := Bundle{}
	cpu, gpu := b.DigestInputs()
	b.HCL = []byte("changed")
	cpu2, gpu2 := b.DigestInputs()
	if cpu == cpu2 || gpu != gpu2 {
		t.Fatal("wrong CPU binding")
	}
	b.DeviceToken = "modified"
	cpu3, gpu3 := b.DigestInputs()
	if cpu3 != cpu2 || gpu3 == gpu2 {
		t.Fatal("wrong GPU binding")
	}
}
