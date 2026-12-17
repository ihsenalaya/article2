package main

import (
	"encoding/json"
	tr "github.com/ihsenalaya/runtime-guard-ebpf-agent/pkg/tpmtrust"
	platform "runtimeguard.local/hcpu-platform"
	"strings"
	"testing"
	"time"
)

func TestVerificationBoundary(t *testing.T) {
	v := strings.Repeat("a", 64)
	m := Allocation{VM: "test-vm", UEID: "test-ueid", GPU: "test-uuid", UID: "pod", Node: "lab", Boot: "boot", Container: v, Name: "vllm", PodSpecHash: v, PID: 7, Cgroup: "901", Image: v, Model: v, RuntimeClass: "nvidia"}
	raw, _ := json.Marshal(m)
	x := platform.VerifierFile{VM: m.VM, UEID: m.UEID, Session: tr.Session{ID: "test", Nonce: v, Decision: v, Policy: v, Node: m.Node, UID: m.UID, Cgroup: m.Cgroup, Generation: 7, KeyName: "000b" + v, Recipient: v, GPU: m.GPU, Assignment: digest(raw), Image: m.Image, Model: m.Model}}
	now := time.Unix(103, 0)
	original := Pins{Verifier: x, Mapping: m, Issued: 100, Expires: 115}
	if err := original.validate(now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"uuid", "UEID", "node", "boot", "PID", "CID", "UID", "expired", "future", "wrong-hash", "unproven", "partial", "unsigned", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			p := original
			switch name {
			case "uuid":
				p.Mapping.GPU += "2"
			case "UEID":
				p.Verifier.UEID += "2"
			case "node":
				p.Mapping.Node += "2"
			case "boot":
				p.Mapping.Boot += "2"
			case "PID":
				p.Mapping.PID++
			case "CID":
				p.Mapping.Container += "2"
			case "UID":
				p.Mapping.UID += "2"
			case "expired":
				p.Expires = 103
			case "future":
				p.Issued = 104
			case "wrong-hash":
				p.Verifier.Session.Assignment = v
			default:
				b, _ := json.Marshal(p)
				h := digest(b)
				proof := []byte("{}")
				if name == "partial" {
					proof = []byte("{")
				}
				if name == "unsigned" {
					h = ""
				}
				if name == "duplicate" {
					proof = []byte(`{"HCL":null,"HCL":null}`)
				}
				if _, err := check(b, h, proof, now); err == nil {
					t.Fatal("incomplete chain accepted")
				}
				return
			}
			if p.validate(now) == nil {
				t.Fatal("drift accepted")
			}
		})
	}
}
