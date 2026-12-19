package loader

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/pathhash"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

// TestGuestTableReplay reads the operator fixture in order, without pacing.
// No real cgroup is assigned. A readback is a table check, not an application
// receipt or a claim that the workload performed the desired action.
func TestGuestTableReplay(t *testing.T) {
	fixture := os.Getenv("RG_LOCAL_TABLE_REPLAY")
	if os.Getenv("RG_DISPOSABLE_GUEST") != "1" || os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" || fixture == "" {
		t.Skip("requires disposable guest and operator trace")
	}
	a, err := Load(lsmdetect.ModeEnforce)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	defer a.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Open(fixture)
	must(err)
	defer file.Close()
	sc := bufio.NewScanner(file)
	type row struct {
		Event      string
		Hz         float64
		Version    int
		Generation int64
		Rule, Hash string
		Accepted   bool
		FileAccess api.FileAccessPolicy
		Status     api.RuntimeSecurityPolicyStatus
	}
	const base = uint64(1 << 50)
	const size = 200
	baseline := pathhash.Hash("/model/inputs/initial")
	var current [size]uint64
	for i := range current {
		current[i] = baseline
		must(a.ApplyPlan(&policy.Plan{CgroupID: base + uint64(i), Config: policy.CgroupConfig{EnforcementMode: 1}, FileRules: []policy.PathRule{{PathHash: baseline, Allow: true}}}))
	}
	var seen int
	issued := make(map[int]row)
	for sc.Scan() {
		var item row
		must(json.Unmarshal(sc.Bytes(), &item))
		if item.Event == "issue" && item.Hz == 10 {
			if !item.Accepted || item.Rule == "" || item.Hash == "" || issued[item.Version].Accepted {
				t.Fatal("invalid source")
			}
			issued[item.Version] = item
			continue
		}
		src, ok := issued[item.Version]
		if !ok || item.Event != "watch" || item.Status.ObservedGeneration != item.Generation || item.Status.Decision != "active" {
			continue
		}
		paths := item.FileAccess.AllowedPathPrefixes
		if len(paths) != 1 || paths[0] != src.Rule || item.Hash != src.Hash || string(item.Status.VerificationStatus) != "Verified" || item.FileAccess.DefaultAction != "deny" {
			t.Fatal("source mismatch")
		}
		// Cycle through 200 synthetic keys. Offset on the second pass so
		// successive inputs to a given key alternate, even with an even size.
		i := (seen + seen/size) % size
		p := &api.RuntimeSecurityPolicy{}
		p.Spec.FileAccess = item.FileAccess
		p.Generation = item.Generation
		plan, skips, err := policy.BuildPlan(base+uint64(i), p, 1)
		must(err)
		if len(skips) != 0 {
			t.Fatal("partial plan")
		}
		must(a.ApplyPlan(plan))
		k := bpfobjs.AgentPathRuleKey{CgroupId: plan.CgroupID, PathHash: pathhash.Hash(paths[0])}
		var action bpfobjs.AgentRuleAction
		must(a.maps.FileRules.Lookup(k, &action))
		var cfg bpfobjs.AgentCgroupConfig
		must(a.maps.CgroupConfigs.Lookup(plan.CgroupID, &cfg))
		if action.Allow != 1 || cfg.DenyOverride != 0 || cfg.EnforcementMode != 1 || cfg.FileDefaultAllow != 0 || current[i] == k.PathHash {
			t.Fatal("incorrect table state")
		}
		previous := k
		previous.PathHash = current[i]
		if err := a.maps.FileRules.Lookup(previous, &action); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal("superseded rule remains")
		}
		t.Logf("readback version=%d key_index=%d generation=%d hash=%016x previous_removed=true", item.Version, i, p.Generation, k.PathHash)
		current[i] = k.PathHash
		seen++
		delete(issued, item.Version)
	}
	must(sc.Err())
	if seen != 600 || len(issued) != 0 {
		t.Fatalf("expected 600 unique versions, got %d with %d outstanding", seen, len(issued))
	}
	for i, hash := range current {
		var act bpfobjs.AgentRuleAction
		must(a.maps.FileRules.Lookup(bpfobjs.AgentPathRuleKey{CgroupId: base + uint64(i), PathHash: hash}, &act))
		if act.Allow != 1 {
			t.Fatalf("unexpected final action for key %d", i)
		}
	}
	t.Logf("table readbacks=%d final keys=%d", seen, size)
}
