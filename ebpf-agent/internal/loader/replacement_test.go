package loader

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
)

// Run in a kernel-capable validation container with
// RUNTIME_GUARD_KERNEL_TESTS=1. These are real kernel maps, not mocks;
// a missing capability is an error when the test is explicitly requested.
func TestApplyPlanReplacesKernelRules(t *testing.T) {
	if os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" {
		t.Skip("real eBPF map regression requires RUNTIME_GUARD_KERNEL_TESTS=1 and kernel capabilities")
	}
	spec, err := bpfobjs.LoadAgent()
	if err != nil {
		t.Fatal(err)
	}
	var a Agent
	maps := []struct {
		name string
		dst  **ebpf.Map
	}{
		{"cgroup_configs", &a.maps.CgroupConfigs},
		{"exec_rules", &a.maps.ExecRules},
		{"file_rules", &a.maps.FileRules},
		{"net_rules", &a.maps.NetRules},
	}
	for _, entry := range maps {
		m, err := ebpf.NewMap(spec.Maps[entry.name])
		if err != nil {
			t.Fatalf("create real map %s: %v", entry.name, err)
		}
		*entry.dst = m
		t.Cleanup(func() { m.Close() })
	}
	old := &policy.Plan{CgroupID: 101,
		ExecRules: []policy.PathRule{{PathHash: 11, Allow: true}},
		FileRules: []policy.PathRule{{PathHash: 12, Allow: true}},
		NetRules:  []policy.NetRule{{DestAddrV4: 13, DestPort: 80, Allow: true}},
	}
	if err := a.ApplyPlan(old); err != nil {
		t.Fatal(err)
	}
	// An unrelated cgroup must retain its permissions.
	other := *old
	other.CgroupID = 202
	if err := a.ApplyPlan(&other); err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyPlan(&policy.Plan{CgroupID: 101}); err != nil {
		t.Fatal(err)
	}
	for _, entry := range maps[1:] {
		m := *entry.dst
		var action bpfobjs.AgentRuleAction
		var key any
		if entry.name == "net_rules" {
			key = networkKey(101, policy.NetRule{DestAddrV4: 13, DestPort: 80, Allow: true})
		} else {
			hash := uint64(11)
			if entry.name == "file_rules" {
				hash = 12
			}
			key = bpfobjs.AgentPathRuleKey{CgroupId: 101, PathHash: hash}
		}
		if err := m.Lookup(key, &action); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("stale key in %s: err=%v", entry.name, err)
		}
		if entry.name == "net_rules" {
			key = networkKey(202, policy.NetRule{DestAddrV4: 13, DestPort: 80, Allow: true})
		} else {
			hash := uint64(11)
			if entry.name == "file_rules" {
				hash = 12
			}
			key = bpfobjs.AgentPathRuleKey{CgroupId: 202, PathHash: hash}
		}
		if err := m.Lookup(key, &action); err != nil || action.Allow != 1 {
			t.Fatalf("unrelated cgroup affected in %s: action=%+v err=%v", entry.name, action, err)
		}
	}
	// A contradictory exec entry must finish denied in the real map.
	if err := a.ApplyPlan(&policy.Plan{CgroupID: 101, ExecRules: []policy.PathRule{
		{PathHash: 11, Allow: true}, {PathHash: 11, Allow: false},
	}}); err != nil {
		t.Fatal(err)
	}
	var action bpfobjs.AgentRuleAction
	if err := a.maps.ExecRules.Lookup(bpfobjs.AgentPathRuleKey{CgroupId: 101, PathHash: 11}, &action); err != nil || action.Allow != 0 {
		t.Fatalf("deny did not win: action=%+v err=%v", action, err)
	}
}
