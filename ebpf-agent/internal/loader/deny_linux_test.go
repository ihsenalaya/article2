package loader

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/pathhash"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"golang.org/x/sys/unix"
)

// Only in the dedicated test guest. A failed cleanup deliberately leaves
// explicit allows installed while all three LSM hooks enforce the override.
func TestDenyOverrideLSM(t *testing.T) {
	if os.Getenv("RUNTIME_GUARD_KERNEL_TESTS") != "1" || os.Getenv("RG_DISPOSABLE_GUEST") != "1" {
		t.Skip("requires disposable test guest")
	}
	if !lsmdetect.BPFLSMActive(lsmdetect.DefaultLSMPath) {
		t.Fatal("BPF-LSM inactive")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%+v", err)
		}
	}
	a, err := Load(lsmdetect.ModeEnforce)
	must(err)
	defer a.Close()
	dir := "/sys/fs/cgroup/rg-loader-test"
	must(os.Mkdir(dir, 0755))
	defer os.Remove(dir)
	var st unix.Stat_t
	must(unix.Stat(dir, &st))
	id := st.Ino
	// Keep a descriptor to leave this cgroup even if all new opens are denied.
	parent, err := os.OpenFile("/sys/fs/cgroup/cgroup.procs", os.O_WRONLY, 0)
	must(err)
	defer parent.Close()
	must(os.WriteFile(dir+"/cgroup.procs", []byte("0"), 0))
	defer func() { _, err := parent.WriteString("0"); must(err) }()
	plan := &policy.Plan{CgroupID: id, Config: policy.CgroupConfig{EnforcementMode: 1},
		ExecRules: []policy.PathRule{{PathHash: pathhash.Hash("/bin/busybox"), Allow: true}},
		FileRules: []policy.PathRule{{PathHash: pathhash.Hash("/init"), Allow: true}},
		NetRules:  []policy.NetRule{{DestAddrV4: 0x0100007f, DestPort: 12345, Allow: true}}}
	check := func(denied bool) {
		t.Helper()
		f, op := os.Open("/init")
		if f != nil {
			f.Close()
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		must(err)
		conn := unix.Connect(fd, &unix.SockaddrInet4{Port: 12345, Addr: [4]byte{127, 0, 0, 1}})
		unix.Close(fd)
		pid, run := syscall.ForkExec("/bin/busybox", []string{"busybox", "true"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
		if run == nil {
			var status syscall.WaitStatus
			_, err = syscall.Wait4(pid, &status, 0, nil)
			must(err)
			if status != 0 {
				t.Fatal(status)
			}
		}
		t.Logf("expectDenied=%v open=%v connect=%v exec=%v", denied, op, conn, run)
		for _, e := range []error{op, conn, run} {
			if denied && !errors.Is(e, unix.EPERM) || !denied && e != nil {
				t.Fatalf("unexpected syscall result %v", e)
			}
		}
	}
	must(a.ApplyPlan(plan))
	check(false)
	original := a.maps.ExecRules
	broken, err := original.Clone()
	must(err)
	must(broken.Close())
	a.maps.ExecRules = broken
	inv, err := a.RevokeCgroup(id)
	if err == nil || !inv.Applied || inv.BeforeNS <= 0 || inv.AfterNS < inv.BeforeNS {
		t.Fatalf("missing cleanup failure or timing %+v %v", inv, err)
	}
	a.maps.ExecRules = original
	t.Logf("cgroup=%d CLOCK_MONOTONIC before_ns=%d after_ns=%d cleanup_error=true", id, inv.BeforeNS, inv.AfterNS)
	var cfg bpfobjs.AgentCgroupConfig
	must(a.maps.CgroupConfigs.Lookup(&id, &cfg))
	if cfg != (bpfobjs.AgentCgroupConfig{EnforcementMode: 1, DenyOverride: 1}) {
		t.Fatalf("invalid override %+v", cfg)
	}
	if a.SetBenchmarkMode(id, 1) == nil {
		t.Fatal("benchmark accepted during invalidation")
	}
	var action bpfobjs.AgentRuleAction
	must(original.Lookup(bpfobjs.AgentPathRuleKey{CgroupId: id, PathHash: pathhash.Hash("/bin/busybox")}, &action))
	if action.Allow != 1 {
		t.Fatal("missing stale exec allow")
	}
	must(a.maps.FileRules.Lookup(bpfobjs.AgentPathRuleKey{CgroupId: id, PathHash: pathhash.Hash("/init")}, &action))
	if action.Allow != 1 {
		t.Fatal("missing stale file allow")
	}
	must(a.maps.NetRules.Lookup(networkKey(id, policy.NetRule{DestAddrV4: 0x0100007f, DestPort: 12345, Allow: true}), &action))
	if action.Allow != 1 {
		t.Fatal("missing stale IPv4 allow")
	}
	t.Log("stale exec, file and IPv4 allows confirmed with deny_override=1")
	check(true)
	again, err := a.RevokeCgroup(id)
	must(err)
	if !again.AlreadyDenied || again.Applied || again.BeforeNS != 0 {
		t.Fatal("retry overwrote invalidation")
	}
	check(true)
	a.maps.ExecRules = broken
	if err := a.ApplyPlan(plan); err == nil {
		t.Fatal("expected regrant failure")
	}
	a.maps.ExecRules = original
	check(true)
	must(a.ApplyPlan(plan))
	check(false)
}

// Audit-only nodes must still be able to load the tracepoint programs.
func TestGuestAuditLoad(t *testing.T) {
	if os.Getenv("RG_DISPOSABLE_GUEST") != "1" {
		t.Skip("requires disposable test guest")
	}
	agent, err := Load(lsmdetect.ModeAudit)
	if err != nil {
		t.Fatalf("%+v", err)
	}
	defer agent.Close()
}
