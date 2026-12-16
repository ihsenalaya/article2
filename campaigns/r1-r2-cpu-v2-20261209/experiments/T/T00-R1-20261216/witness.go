// Laboratory control. Sign only a fresh, already authentic T-series test
// report from worker A, using B's local key. Never send the seed over SSH.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	"os"
	"regexp"
	"time"
)

func must(ok bool) {
	if !ok {
		panic("invalid T control")
	}
}
func main() {
	host, err := os.Hostname()
	must(err == nil && host == "runtimeguard-worker-b" && os.Geteuid() == 0)
	key, err := hex.DecodeString(os.Args[1])
	must(err == nil && len(key) == 32)
	var report api.RuntimePlacementEvidence
	must(json.NewDecoder(os.Stdin).Decode(&report) == nil)
	p := evidence.PayloadFromObject(&report)
	must(p.NodeName == "runtimeguard-worker-a" && regexp.MustCompile("^rgp-(t-[0-9]{3}|pilot)-[a-f0-9]{8}$").MatchString(p.TargetRefName))
	must(p.TargetRefNamespace == "run-"+p.TargetRefName && report.Name == p.TargetRefName)
	must(p.AuthorizationState == "authorized" && time.Now().Unix()-p.IssuedAt <= 15 && time.Now().Unix() >= p.IssuedAt)
	must(evidence.Verify(key, p, evidence.SignatureFromObject(&report)) == nil)
	seed, err := os.ReadFile("/var/lib/runtimeguard/t-node-v1/seed")
	must(err == nil && len(seed) == 32)
	sig, err := evidence.Sign(ed25519.NewKeyFromSeed(seed), p.MonitorID, p)
	must(err == nil && sig.PayloadDigest == report.Status.Signature.PayloadDigest)
	fmt.Println(sig.SignatureHex)
}
