// Command f1-generator measures a single sequential R2.13 exec batch.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const target = "/bin/true"

type usage struct {
	SelfUser     int64 `json:"self_user_us"`
	SelfSys      int64 `json:"self_sys_us"`
	ChildrenUser int64 `json:"children_user_us"`
	ChildrenSys  int64 `json:"children_sys_us"`
}

type result struct {
	Variant     string `json:"variant"`
	N           int    `json:"n"`
	Target      string `json:"target"`
	Concurrency int    `json:"concurrency"`
	GoVersion   string `json:"go_version"`
	GoMaxProcs  int    `json:"gomaxprocs"`
	PID         int    `json:"pid"`
	CgroupPath  string `json:"cgroup_path"`
	CgroupID    uint64 `json:"cgroup_id"`
	Clock       string `json:"clock"`
	StartNS     int64  `json:"start_ns"`
	EndNS       int64  `json:"end_ns"`
	WallNS      int64  `json:"wall_ns"`
	Before      usage  `json:"before"`
	After       usage  `json:"after"`
	usage
	Attempted int    `json:"attempted"`
	Completed int    `json:"completed"`
	Errors    int    `json:"errors"`
	ChildPIDs []int  `json:"child_pids"`
	Failure   string `json:"failure,omitempty"`
}

// Both options are mandatory. Accept only the fixed literal spellings.
func parseArgs(args []string) (variant string, n int, valid bool) {
	if len(args) != 2 {
		return "", 0, false
	}
	for _, arg := range args {
		switch arg {
		case "--variant=original", "--variant=inherited":
			variant = strings.TrimPrefix(arg, "--variant=")
		case "--n=100":
			n = 100
		case "--n=2000":
			n = 2000
		default:
			return "", 0, false
		}
	}
	return variant, n, variant != "" && n != 0
}

func monotonicNS() (int64, error) {
	const clockMonotonic = 1 // Linux CLOCK_MONOTONIC
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, errno
	}
	return ts.Nano(), nil
}

func microseconds(t syscall.Timeval) int64 {
	return int64(t.Sec)*1_000_000 + int64(t.Usec)
}

func snapshot() (usage, error) {
	var self, children syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &self); err != nil {
		return usage{}, err
	}
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &children); err != nil {
		return usage{}, err
	}
	return usage{microseconds(self.Utime), microseconds(self.Stime),
		microseconds(children.Utime), microseconds(children.Stime)}, nil
}

func (u usage) minus(v usage) (usage, bool) {
	d := usage{u.SelfUser - v.SelfUser, u.SelfSys - v.SelfSys,
		u.ChildrenUser - v.ChildrenUser, u.ChildrenSys - v.ChildrenSys}
	return d, d.SelfUser >= 0 && d.SelfSys >= 0 && d.ChildrenUser >= 0 && d.ChildrenSys >= 0
}

func cgroupPath(data string) (string, error) {
	for _, line := range strings.Split(data, "\n") {
		path, found := strings.CutPrefix(line, "0::")
		if found && filepath.IsAbs(path) && filepath.Clean(path) == path {
			return path, nil
		}
	}
	return "", errors.New("missing or noncanonical unified cgroup path")
}

// The worker runs in the host cgroup namespace with the unified mount here.
func currentCgroup() (string, uint64, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", 0, err
	}
	path, err := cgroupPath(string(data))
	if err != nil {
		return "", 0, err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join("/sys/fs/cgroup", path), &st); err != nil {
		return path, 0, err
	}
	return path, st.Ino, nil
}

func command(inherited bool) *exec.Cmd {
	cmd := exec.Command(target)
	if inherited {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	}
	return cmd
}

func measure(variant string, n int) result {
	r := result{Variant: variant, N: n, Target: target, Concurrency: 1,
		GoVersion: runtime.Version(), GoMaxProcs: runtime.GOMAXPROCS(0),
		PID: os.Getpid(), Clock: "CLOCK_MONOTONIC", ChildPIDs: make([]int, n)}
	inherited := variant == "inherited"
	var err error
	if r.Before, err = snapshot(); err != nil {
		r.Failure = "getrusage_before"
		return r
	}
	if r.StartNS, err = monotonicNS(); err != nil {
		r.Failure = "clock_before"
		return r
	}
	for i := 0; i < n; i++ {
		cmd := command(inherited)
		r.Attempted++
		if cmd.Run() != nil {
			r.Errors++
		} else {
			r.Completed++
		}
		if cmd.Process != nil {
			r.ChildPIDs[i] = cmd.Process.Pid
		}
	}
	var clockErr, usageErr, cgroupErr error
	r.EndNS, clockErr = monotonicNS()
	r.After, usageErr = snapshot()

	// No observation of procfs or cgroupfs in the measured loop.
	r.CgroupPath, r.CgroupID, cgroupErr = currentCgroup()
	var valid bool
	r.usage, valid = r.After.minus(r.Before)
	r.WallNS = r.EndNS - r.StartNS
	switch {
	case clockErr != nil || r.WallNS <= 0:
		r.Failure = "clock_after"
	case usageErr != nil || !valid:
		r.Failure = "getrusage_after"
	case cgroupErr != nil || r.CgroupID == 0:
		r.Failure = "cgroup_after"
	case r.Errors != 0:
		r.Failure = "child_execution"
	}
	return r
}

func main() {
	variant, n, valid := parseArgs(os.Args[1:])
	if !valid {
		fmt.Fprintln(os.Stderr, "usage: f1-generator --variant=original|inherited --n=100|2000")
		os.Exit(2)
	}
	r := measure(variant, n)
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil || r.Failure != "" {
		os.Exit(1)
	}
}
