package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

// CPU rehearsal only. No external process is traced. Linux stops our own
// child at each successful exec until the parent acknowledges the event.
func simulate(dir, arm string, r *result) ([]event, error) {
	if arm != "allow" && arm != "deny" {
		return nil, errors.New("unknown rehearsal")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	script := "exit 0"
	if arm == "allow" {
		script = "exec /bin/true"
	}
	c := exec.Command("/bin/sh", "-c", script)
	c.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if e := c.Start(); e != nil {
		return nil, e
	}
	defer c.Process.Release()
	pid := c.Process.Pid
	r.PID = pid
	var ws syscall.WaitStatus
	if _, e := syscall.Wait4(pid, &ws, 0, nil); e != nil || !ws.Stopped() {
		return nil, errors.New("no initial hold")
	}
	defer func() {
		if !r.Withdrawn {
			c.Process.Kill()
			syscall.Wait4(pid, &ws, 0, nil)
		}
	}()
	proc := fmt.Sprintf("/proc/%d/exe", pid)
	var e error
	if r.Exe, e = os.Readlink(proc); e != nil {
		return nil, e
	}
	if e = syscall.PtraceSetOptions(pid, syscall.PTRACE_O_TRACEEXEC); e != nil {
		return nil, e
	}
	r.Start = now()
	if e = publish(dir, "ready.json", r); e != nil {
		return nil, e
	}
	var rows []event
	for {
		if e = syscall.PtraceCont(pid, 0); e != nil {
			return rows, e
		}
		if _, e = syscall.Wait4(pid, &ws, 0, nil); e != nil {
			return rows, e
		}
		x := event{NS: now(), PID: pid, TID: pid, Kind: "exit"}
		if ws.Exited() && ws.ExitStatus() == 0 {
			r.Withdrawn = true
			rows = append(rows, x)
			break
		}
		if !ws.Stopped() || ws.TrapCause() != syscall.PTRACE_EVENT_EXEC {
			return rows, errors.New("unexpected child event")
		}
		x.Kind = "exec"
		x.File, e = os.Readlink(proc)
		if e != nil {
			return rows, e
		}
		x.Comm = filepath.Base(x.File)
		rows = append(rows, x)
	}
	r.End = now()
	r.Generated = uint64(len(rows))
	if (arm == "allow" && (len(rows) != 2 || rows[0].Comm != "true")) || (arm == "deny" && len(rows) != 1) {
		return rows, errors.New("unexpected rehearsal outcome")
	}
	return rows, nil
}
