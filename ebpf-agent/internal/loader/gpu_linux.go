package loader

import (
	"errors"
	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
)

// Read all matching keys. Looking up expected keys alone misses residual grants.
func exactGPUKeys[K comparable](m *ebpf.Map, belongs func(K) bool, want map[K]bpfobjs.AgentRuleAction) error {
	var k K
	var v bpfobjs.AgentRuleAction
	it := m.Iterate()
	for it.Next(&k, &v) {
		if !belongs(k) {
			continue
		}
		if x, ok := want[k]; !ok || x != v {
			return errors.New("GPU rule disagreement")
		}
		delete(want, k)
	}
	if err := it.Err(); err != nil {
		return err
	}
	if len(want) != 0 {
		return errors.New("missing GPU rules")
	}
	return nil
}
func (a *Agent) CheckGPUPlan(p *policy.Plan) error {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	if p == nil || a.mode != lsmdetect.ModeEnforce || p.Config != (policy.CgroupConfig{EnforcementMode: 1}) {
		return errors.New("GPU requires enforce and default deny")
	}
	id := p.CgroupID
	config := func() error {
		var got bpfobjs.AgentCgroupConfig
		if err := a.maps.CgroupConfigs.Lookup(&id, &got); err != nil {
			return err
		}
		if got != (bpfobjs.AgentCgroupConfig{EnforcementMode: 1}) {
			return errors.New("GPU cgroup config mismatch")
		}
		return nil
	}
	if err := config(); err != nil {
		return err
	}
	leaf := func(k bpfobjs.AgentPathRuleKey) bool { return k.CgroupId == id }
	if err := exactGPUKeys(a.maps.ExecRules, leaf, pathActions(id, p.ExecRules)); err != nil {
		return err
	}
	if err := exactGPUKeys(a.maps.FileRules, leaf, pathActions(id, p.FileRules)); err != nil {
		return err
	}
	net := map[bpfobjs.AgentNetRuleKey]bpfobjs.AgentRuleAction{}
	for _, r := range p.NetRules {
		net[bpfobjs.AgentNetRuleKey{CgroupId: id, DestAddrV4: r.DestAddrV4, DestPort: r.DestPort}] = bpfobjs.AgentRuleAction{Allow: boolToU8(r.Allow)}
	}
	if err := exactGPUKeys(a.maps.NetRules, func(k bpfobjs.AgentNetRuleKey) bool { return k.CgroupId == id }, net); err != nil {
		return err
	}
	return config()
}
