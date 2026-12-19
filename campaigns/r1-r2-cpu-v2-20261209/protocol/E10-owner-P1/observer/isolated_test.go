package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// Opt-in local calibration only. When the test process shares the root
// cgroup with other processes, filter first by the PID of a private child.
// The child cannot execute until both links have attached. Before it can
// be reaped, the links must be detached, so no PID reuse is possible.
func TestPrivateKernelChild(t *testing.T) {
	if os.Getenv("RG_OBSERVER_OWN_CHILD") != "yes" {
		t.Skip("requires local BPF permissions")
	}
	arg, off, e := offsets()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command("/bin/sh", "-c", "read x && exec /bin/true")
	pipe, e := c.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { pipe.Close(); c.Process.Kill(); c.Wait() }()
	pid := c.Process.Pid
	procns, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		t.Fatal(err)
	}
	ns := procns.Sys().(*syscall.Stat_t)
	file := fmt.Sprintf("/proc/%d/cgroup", pid)
	groups, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	group := strings.TrimSpace(string(groups))
	if !strings.HasPrefix(group, "0::/") {
		t.Fatal("cgroup v2 required")
	}
	path := filepath.Join("/sys/fs/cgroup", group[3:])
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	r := result{PID: pid, Leaf: info.Sys().(*syscall.Stat_t).Ino}
	var s sensor
	defer s.close()
	s.counts, e = ebpf.NewMap(&ebpf.MapSpec{Name: "rg_test_count", Type: ebpf.Array, KeySize: 4, ValueSize: 24, MaxEntries: 1})
	if e != nil {
		t.Fatal(e)
	}
	s.events, e = ebpf.NewMap(&ebpf.MapSpec{Name: "rg_test_events", Type: ebpf.Hash, KeySize: 16, ValueSize: 240, MaxEntries: 16})
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []int32{1, 2} {
		name := map[int32]string{1: "exec", 2: "exit"}[kind]
		local := asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1), asm.LoadImm(asm.R1, int64(ns.Dev), asm.DWord), asm.LoadImm(asm.R2, int64(ns.Ino), asm.DWord),
			asm.Mov.Reg(asm.R3, asm.R10), asm.Add.Imm(asm.R3, -8), asm.Mov.Imm(asm.R4, 8),
			asm.FnGetNsCurrentPidTgid.Call(), asm.JNE.Imm(asm.R0, 0, "end"), asm.LoadMem(asm.R0, asm.R10, -4, asm.Word),
			asm.JNE.Imm(asm.R0, int32(pid), "end"), asm.Mov.Reg(asm.R1, asm.R6),
		}
		local = append(local, instructions(s.counts.FD(), s.events.FD(), kind, arg, off)...)
		p, e := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "rg_child_" + name, Type: ebpf.RawTracepoint, License: "GPL", Instructions: local})
		if e != nil {
			t.Fatalf("%+v", e)
		}
		l, e := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_" + name, Program: p})
		p.Close()
		if e != nil {
			t.Fatal(e)
		}
		s.links = append(s.links, l)
	}
	r.Start = now()
	if e = s.arm(r.Leaf); e != nil {
		t.Fatal(e)
	}
	if _, e = pipe.Write([]byte("run\n")); e != nil {
		t.Fatal(e)
	}
	// Wait for the child, retaining its PID until after detach.
	var siginfo unix.Siginfo
	if e = unix.Waitid(unix.P_PID, pid, &siginfo, unix.WEXITED|unix.WNOWAIT, nil); e != nil {
		t.Fatal(e)
	}
	r.End = now()
	data, e := s.drain(&r)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("targeted local child only, generated=%d dropped=%d received=%d", r.Generated, r.Dropped, len(data))
	if r.Generated != 2 || r.Dropped != 0 || len(data) != 2 || data[0].PID != data[1].PID || data[0].Kind != "exec" || data[0].File != "/bin/true" || data[1].Kind != "exit" {
		t.Fatal("incomplete private child observation")
	}
}
