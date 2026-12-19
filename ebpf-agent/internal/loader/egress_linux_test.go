package loader

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"golang.org/x/sys/unix"
)

func TestEmbeddedPolicyABI(t *testing.T) {
	spec, err := bpfobjs.LoadAgent()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(append([]string{}, enforceProgramNames...), auditProgramNames...) {
		if spec.Programs[name] == nil {
			t.Fatalf("missing program %s", name)
		}
	}
	if len(ActivePrograms(lsmdetect.ModeEnforce, false)) != 6 || len(ActivePrograms(lsmdetect.ModeEnforce, true)) != 7 || len(ActivePrograms(lsmdetect.ModeAudit, true)) != 4 {
		t.Fatal("wrong hook identity")
	}
	if len(enforceProgramNames) != 7 || len(spec.Programs) != len(auditProgramNames)+len(enforceProgramNames) {
		t.Fatal("unclassified hook")
	}
	if m := spec.Maps["net_rules"]; m.Type != ebpf.LPMTrie || int(m.KeySize) != binary.Size(bpfobjs.AgentNetRuleKey{}) || m.KeySize != 32 {
		t.Fatal("network trie mismatch")
	}
	if spec.Maps["file_ids"].Type != ebpf.InodeStorage {
		t.Fatal("wrong file storage type")
	}
	k := networkKey(17, policy.NetRule{IPv6: true, CIDR: "2001:db8::/32", DestAddrV6: [16]byte{0x20, 1, 13, 184}, PrefixBits: 32})
	if k.Family != unix.AF_INET6 || k.Deny != 1 || k.CgroupId != 17 || k.Prefixlen != 128 || k.Addr[3] != 184 {
		t.Fatal(k)
	}
	k = networkKey(18, policy.NetRule{CIDR: "0.0.0.0/0", Allow: true, DestPort: 443})
	if k.Family != unix.AF_INET || k.Deny != 0 || k.CgroupId != 18 || k.Prefixlen != 96 || k.DestPort != 443 {
		t.Fatal(k)
	}
}

// This isolated load check does not generate traffic or execute probes.
func TestGuestPolicyLoad(t *testing.T) {
	if os.Getenv("RG_DISPOSABLE_GUEST") != "1" || os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" {
		t.Skip("requires disposable guest")
	}
	a, err := Load(lsmdetect.ModeEnforce)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	defer a.Close()
	if len(a.links) != 3 {
		t.Fatalf("missing supplemental links, got %d", len(a.links))
	}
	p := &policy.Plan{CgroupID: 100001, NetRules: []policy.NetRule{
		{IPv6: true, CIDR: "2001:db8::/32", DestAddrV6: [16]byte{32, 1, 13, 184}, PrefixBits: 32, DestPort: 443, Allow: true},
		{CIDR: "192.0.2.0/24", DestAddrV4: 0x200c0, PrefixBits: 24},
	}}
	if err := a.ApplyPlan(p); err != nil {
		t.Fatal(err)
	}
	for _, r := range p.NetRules {
		k := networkKey(p.CgroupID, r)
		if r.IPv6 {
			k.Prefixlen = netFixedBits + 128
			k.Addr[15] = 1
		} else {
			k.Prefixlen = netFixedBits + 32
			k.Addr[3] = 37
		}
		var act bpfobjs.AgentRuleAction
		if err := a.maps.NetRules.Lookup(k, &act); err != nil || act.Allow != boolToU8(r.Allow) {
			t.Fatalf("lookup: %v, action %v", err, act)
		}
		k.CgroupId++
		if err := a.maps.NetRules.Lookup(k, &act); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal("unscoped rule")
		}
	}
	if _, err := a.RevokeCgroup(p.CgroupID); err != nil {
		t.Fatal(err)
	}
}

// Exercise metadata binding, generation replacement and clean-up using
// kernel tables only, without invoking a prohibited workload operation.
func TestGuestFileIdentity(t *testing.T) {
	if os.Getenv("RG_DISPOSABLE_GUEST") != "1" || os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" {
		t.Skip("requires disposable guest")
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
	// A scratch directory models the same cgroup.procs interface without
	// putting any test process under policy.
	leaf := t.TempDir()
	must(os.WriteFile(leaf+"/cgroup.procs", []byte(strconv.Itoa(os.Getpid())+"\n"), 0600))
	id, err := cgroupmap.CgroupID(leaf)
	must(err)
	p := &policy.Plan{CgroupID: id, LeafPath: leaf, PolicyUID: "fixture", Generation: 1, Config: policy.CgroupConfig{EnforcementMode: 1}, FileRules: []policy.PathRule{{Path: "/init", Allow: true}, {Path: "/init", Allow: false}}}
	must(a.ApplyPlan(p))
	pins := a.filePins[id]
	if pins == nil || len(pins.actions) != 1 {
		t.Fatal("missing inode binding")
	}
	for k := range pins.actions {
		var v bpfobjs.AgentRuleAction
		must(a.maps.FileIdRules.Lookup(k, &v))
		if v.Allow != 0 || k.Id == 0 || k.CgroupId != id {
			t.Fatal("wrong inode rule")
		}
		must(a.ApplyPlan(p))
		if a.filePins[id] != pins {
			t.Fatal("unstable binding")
		}
		p.Generation++
		p.FileRules = p.FileRules[:1]
		must(a.ApplyPlan(p))
		must(a.maps.FileIdRules.Lookup(k, &v))
		if v.Allow != 1 {
			t.Fatal("stale policy")
		}
		_, err = a.RevokeCgroup(id)
		must(err)
		if a.filePins[id] != nil || !errors.Is(a.maps.FileIdRules.Lookup(k, &v), ebpf.ErrKeyNotExist) {
			t.Fatal("residual binding")
		}
	}
}
