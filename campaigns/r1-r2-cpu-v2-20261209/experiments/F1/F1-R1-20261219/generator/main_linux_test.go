package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestClosedInterface(t *testing.T) {
	for _, variant := range []string{"original", "inherited"} {
		for arg, count := range map[string]int{"--n=100": 100, "--n=2000": 2000} {
			flag := "--variant=" + variant
			for _, args := range [][]string{{arg, flag}, {flag, arg}} {
				if v, n, ok := parseArgs(args); !ok || v != variant || n != count {
					t.Fatalf("rejected %q", args)
				}
			}
		}
	}
	for _, args := range [][]string{
		nil, {"--variant=original"}, {"--n=100"},
		{"--variant=original", "--variant=inherited"}, {"--n=100", "--n=2000"},
		{"--n=2000", "--variant=other"}, {"--n=0", "--variant=inherited"},
		{"--n=0100", "--variant=inherited"}, {"--variant=original", "--n=2001"},
		{"--variant=original", "--n=100", "--target=/bin/true"},
		{"--variant=original", "--n=100", "/bin/true"},
	} {
		if _, _, ok := parseArgs(args); ok {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestOnlyStreamsDiffer(t *testing.T) {
	a, b := command(false), command(true)
	if a.Path != "/bin/true" || b.Path != a.Path || len(a.Args) != 1 || len(b.Args) != 1 ||
		a.Args[0] != a.Path || b.Args[0] != b.Path || a.Env != nil || b.Env != nil ||
		a.Dir != "" || b.Dir != "" || a.SysProcAttr != nil || b.SysProcAttr != nil {
		t.Fatal("unexpected child settings")
	}
	if a.Stdin != nil || a.Stdout != nil || a.Stderr != nil ||
		b.Stdin != os.Stdin || b.Stdout != os.Stdout || b.Stderr != os.Stderr {
		t.Fatal("incorrect stream assignments")
	}
}

func TestCgroupPath(t *testing.T) {
	for data, want := range map[string]string{
		"0::/\n": "/", "1:cpu:/old\n0::/f1/slot-01\n": "/f1/slot-01",
		"1:cpu:/old\n": "", "0::relative": "", "0::/../foreign": "",
	} {
		got, err := cgroupPath(data)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("cgroupPath(%q) = %q, %v", data, got, err)
		}
	}
}

func TestPerCounterDeltas(t *testing.T) {
	before := usage{100, 200, 300, 400}
	after := usage{101, 202, 303, 404}
	if got, valid := after.minus(before); !valid || got != (usage{1, 2, 3, 4}) {
		t.Fatalf("deltas %v valid %t", got, valid)
	}
	after.ChildrenSys = 399
	if _, valid := after.minus(before); valid {
		t.Fatal("counter regression accepted")
	}
}

func TestLocalControls(t *testing.T) {
	for _, variant := range []string{"original", "inherited"} {
		t.Run(variant, func(t *testing.T) {
			const n = 100
			r := measure(variant, n)
			if r.Failure != "" || r.Attempted != n || r.Completed != n || r.Errors != 0 ||
				len(r.ChildPIDs) != n || r.PID != os.Getpid() || r.CgroupID == 0 || r.CgroupPath == "" {
				t.Fatalf("incomplete control: %+v", r)
			}
			if r.StartNS <= 0 || r.EndNS <= r.StartNS || r.WallNS != r.EndNS-r.StartNS {
				t.Fatal("clock inconsistency")
			}
			for _, pid := range r.ChildPIDs {
				if pid <= 0 || pid == r.PID {
					t.Fatalf("invalid child PID %d", pid)
				}
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"self_user_us", "self_sys_us", "children_user_us", "children_sys_us"} {
				var before, after map[string]int64
				var delta int64
				if json.Unmarshal(fields[k], &delta) != nil || json.Unmarshal(fields["before"], &before) != nil ||
					json.Unmarshal(fields["after"], &after) != nil || delta != after[k]-before[k] || delta < 0 {
					t.Errorf("invalid JSON counter %q", k)
				}
			}
			if r.SelfUser+r.SelfSys == 0 || r.ChildrenUser+r.ChildrenSys == 0 {
				t.Fatal("expected CPU use by both generator and children")
			}
		})
	}
}
