package loader

import (
	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"os"
	"testing"
)

type memoryTable struct {
	cfg                   bpfobjs.AgentCgroupConfig
	fail, removed, sticky bool
}

func (m *memoryTable) Lookup(k, v any) error {
	if m.removed && !m.sticky {
		return ebpf.ErrKeyNotExist
	}
	*v.(*bpfobjs.AgentCgroupConfig) = m.cfg
	return nil
}
func (m *memoryTable) Delete(k any) error {
	if m.fail {
		return os.ErrPermission
	}
	m.removed = true
	return nil
}
func TestRetireDeny(t *testing.T) {
	yes := func() error { return nil }
	no := func() error { return os.ErrPermission }
	for _, name := range []string{"ok", "rules", "live", "active", "audit", "failure", "unconfirmed"} {
		t.Run(name, func(t *testing.T) {
			m := memoryTable{cfg: bpfobjs.AgentCgroupConfig{EnforcementMode: 1, DenyOverride: 1}}
			clean, gone := yes, yes
			switch name {
			case "rules":
				clean = no
			case "live":
				gone = no
			case "active":
				m.cfg.DenyOverride = 0
			case "audit":
				m.cfg.EnforcementMode = 0
			case "failure":
				m.fail = true
			case "unconfirmed":
				m.sticky = true
			}
			err := retireDeny(&m, 13272, clean, gone)
			if (err == nil) != (name == "ok") || m.removed != (name == "ok" || name == "unconfirmed") {
				t.Fatal(name, err)
			}
			if name == "ok" && retireDeny(&m, 13272, yes, yes) != nil {
				t.Fatal("idempotence")
			}
		})
	}
}
