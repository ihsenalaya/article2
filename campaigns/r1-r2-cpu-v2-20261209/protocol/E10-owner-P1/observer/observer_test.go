package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestInstructions(t *testing.T) {
	if binary.Size(record{}) != 240 || binary.Size(totals{}) != 24 {
		t.Fatal("map layout drift")
	}
	arg, off, err := offsets()
	if err != nil {
		t.Skipf("BTF unavailable, cannot preflight this kernel: %v", err)
	}
	t.Logf("raw trace argument byte offset %d, linux_binprm.filename offset %d", arg, off)
	for _, kind := range []int32{1, 2} {
		var raw bytes.Buffer
		if e := instructions(5, 6, kind, arg, off).Marshal(&raw, binary.LittleEndian); e != nil {
			t.Fatal(e)
		}
	}
}
func TestCoverage(t *testing.T) {
	for _, tc := range []string{"ok", "loss", "absent-exit", "same-pid-other-leaf", "wrong-exit", "partial", "premature", "unidentified", "unmatched"} {
		t.Run(tc, func(t *testing.T) {
			r := result{PID: 4, Leaf: 7, Start: 20, End: 80, Generated: 2, Withdrawn: true}
			rows := []event{{NS: 21, PID: 4, TID: 4, Kind: "exec", Leaf: 7, File: "/usr/bin/true"}, {NS: 50, PID: 4, TID: 4, Kind: "exit", Leaf: 7}}
			switch tc {
			case "loss":
				r.Dropped = 1
			case "absent-exit":
				rows = rows[:1]
				r.Generated = 1
			case "same-pid-other-leaf":
				rows[1].Leaf = 8
			case "wrong-exit":
				rows[1].TID = 9
			case "partial":
				r.Withdrawn = false
			case "premature":
				rows[0].NS = 19
			case "unidentified":
				rows[0].File = ""
			case "unmatched":
				r.Generated = 3
			}
			if (assess(&r, rows) == nil) != (tc == "ok") {
				t.Fatal("ambiguous coverage decision")
			}
		})
	}
}
func TestChild(t *testing.T) {
	for _, arm := range []string{"allow", "deny"} {
		t.Run(arm, func(t *testing.T) {
			dir := t.TempDir()
			r := result{Simulated: true}
			rows, e := simulate(dir, arm, &r)
			if e != nil {
				t.Fatal(e)
			}
			if e = assess(&r, rows); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(filepath.Join(dir, "ready.json")); e != nil {
				t.Fatal(e)
			}
			if (r.Execs == 1) != (arm == "allow") {
				t.Fatal("missing exec observation")
			}
		})
	}
}
