package loader

import (
	"errors"
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
)

type denyTable interface {
	Lookup(interface{}, interface{}) error
	Delete(interface{}) error
}

// The only map writer is this agent. The caller holds policyMu until readback.
func retireDeny(table denyTable, id uint64, noRules, gone func() error) error {
	if id == 0 || noRules == nil || gone == nil {
		return fmt.Errorf("unverified retirement")
	}
	if err := noRules(); err != nil {
		return err
	}
	var value bpfobjs.AgentCgroupConfig
	err := table.Lookup(&id, &value)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if value != (bpfobjs.AgentCgroupConfig{EnforcementMode: 1, DenyOverride: 1}) {
		return fmt.Errorf("not a retired denial")
	}
	if err := gone(); err != nil {
		return err
	}
	if err := table.Delete(&id); err != nil {
		return err
	}
	if err := table.Lookup(&id, &value); !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("absence unconfirmed: %v", err)
	}
	return nil
}

func (a *Agent) RetireGPUOverride(id uint64, gone func() error) error {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	if a.mode != lsmdetect.ModeEnforce {
		return fmt.Errorf("unexpected mode")
	}
	return retireDeny(a.maps.CgroupConfigs, id, func() error {
		if len(a.execKeys[id])+len(a.fileKeys[id])+len(a.netKeys[id])+len(a.identityKeys[id]) != 0 {
			return fmt.Errorf("indexed rules remain")
		}
		path := func(k bpfobjs.AgentPathRuleKey) bool { return k.CgroupId == id }
		if err := exactGPUKeys(a.maps.ExecRules, path, nil); err != nil {
			return err
		}
		if err := exactGPUKeys(a.maps.FileRules, path, nil); err != nil {
			return err
		}
		if err := exactGPUKeys(a.maps.FileIdRules, func(k bpfobjs.AgentFileIdKey) bool { return k.CgroupId == id }, nil); err != nil {
			return err
		}
		return exactGPUKeys(a.maps.NetRules, func(k bpfobjs.AgentNetRuleKey) bool { return k.CgroupId == id }, nil)
	}, gone)
}
