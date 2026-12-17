package main

import (
	"encoding/binary"
	"testing"
)

func TestObjectShape(t *testing.T) {
	s := spec()
	if len(s.Programs) != 1 || len(s.Maps) != 4 || len(s.Variables) != 0 || s.Programs["lsm_file_open"] == nil {
		t.Fatal("unexpected access")
	}
}
func TestScope(t *testing.T) {
	if !unit.MatchString("rgh0smoke0123456789abcdef") {
		t.Fatal("unit")
	}
	for _, x := range []string{"", "system", "system.slice", "rgh0smoke1234", "rgh0smoke0123456789abcdef/../"} {
		if unit.MatchString(x) {
			t.Fatal(x)
		}
	}
	if config() != [8]byte{1, 1, 1, 1, 1, 0, 0, 0} || key(1, "/test") == key(2, "/test") || key(1, "/test") == key(1, "/test2") {
		t.Fatal("unsafe key/defaults")
	}
}
func TestEvidence(t *testing.T) {
	b := make([]byte, 296)
	b[0] = 1
	b[8] = 42
	b[16] = 3
	b[20] = 4
	b[24] = 2
	b[25] = 1
	b[26] = 1
	copy(b[36:], "/run/mock")
	ok := func() bool { return event(b, 1, 3, 4, "/run/mock", 1, 41, 43) }
	if !ok() {
		t.Fatal("valid event")
	}
	for _, i := range []int{0, 8, 16, 20, 24, 25, 26, 36} {
		b[i] ^= 8
		if ok() {
			t.Fatal(i)
		}
		b[i] ^= 8
	}
	binary.LittleEndian.PutUint64(b[8:], 44)
	if ok() {
		t.Fatal("late")
	}
	if event(b[:292], 1, 3, 4, "/run/mock", 1, 41, 44) {
		t.Fatal("truncation")
	}
}
