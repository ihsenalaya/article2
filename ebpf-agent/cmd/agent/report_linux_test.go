package main

import (
	"fmt"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleReport(n int64) *api.RuntimePlacementEvidence {
	x := new(api.RuntimePlacementEvidence)
	s := &x.Status
	s.PodUID = "12345678-0001-4abc-8000-0123456789ab"
	s.MonitorEpoch = "one"
	s.CgroupID = "13272"
	s.EvidenceSequence = n
	s.Signature.Signature = "fixture"
	s.Signature.PayloadDigest = fmt.Sprintf("%064x", n)
	if n > 1 {
		s.PreviousEvidenceDigest = fmt.Sprintf("%064x", n-1)
	}
	return x
}
func TestReportCapture(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	for i := int64(1); i <= 100; i++ {
		x := sampleReport(i)
		if err := storeReport(dir, x, func() error {
			pending := filepath.Join(dir, x.Status.PodUID, fmt.Sprintf("%020d.prepared.json", i))
			if _, err := os.Stat(pending); err != nil {
				t.Fatal("not written first")
			}
			x.ResourceVersion = "101"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	ls, err := os.ReadDir(filepath.Join(dir, sampleReport(1).Status.PodUID))
	if err != nil || len(ls) != 200 {
		t.Fatal("missing publication")
	}
}
func TestReportReject(t *testing.T) {
	for _, name := range []string{"gap", "repeat", "epoch", "digest", "restart", "leaf", "binding", "API", "drift", "unsafe"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "reports")
			yes := func() error { return nil }
			if err := storeReport(dir, sampleReport(1), yes); err != nil {
				t.Fatal(err)
			}
			x := sampleReport(2)
			publish := yes
			switch name {
			case "gap":
				x = sampleReport(3)
			case "repeat":
				x = sampleReport(1)
			case "epoch":
				x.Status.MonitorEpoch = "other"
			case "digest":
				x.Status.PreviousEvidenceDigest = strings.Repeat("0", 64)
			case "restart":
				x = sampleReport(1)
				x.Status.MonitorEpoch = "other"
			case "leaf":
				x.Status.CgroupID = "14343"
			case "binding":
				x.Status.TrustBinding = "different"
			case "API":
				publish = func() error { return os.ErrPermission }
			case "drift":
				publish = func() error { x.Status.CgroupID = "9999"; return nil }
			case "unsafe":
				x.Status.PodUID = "../fake"
			}
			if storeReport(dir, x, publish) == nil {
				t.Fatal("accepted invalid sequence")
			}
			if name == "API" || name == "drift" {
				if storeReport(dir, sampleReport(2), yes) == nil {
					t.Fatal("ambiguous sequence reused")
				}
				if storeReport(dir, sampleReport(3), yes) == nil {
					t.Fatal("ignored uncertain publication")
				}
			}
		})
	}
}
