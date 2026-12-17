package main

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
	"testing"
)

func TestObjectShape(t *testing.T) {
	s := spec()
	if len(s.Programs) != 1 || len(s.Maps) != 4 || len(s.Variables) != 0 || s.Programs["lsm_file_open"] == nil {
		t.Fatal("unexpected access")
	}
}
func TestScope(t *testing.T) {
	if !unit.MatchString("rgh0device0123456789abcdef") {
		t.Fatal("unit")
	}
	for _, x := range []string{"", "system", "system.slice", "rgh0device1234", "rgh0device0123456789abcdef/../"} {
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
	b[24] = 4
	b[25] = 1
	b[26] = 1
	copy(b[36:], "/dev/nvidia0")
	ok := func() bool { return event(b, 1, 3, 4, "/dev/nvidia0", 1, 41, 43) }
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
	b[24] = 2
	if ok() {
		t.Fatal("ordinary file event")
	}
	b[24] = 4
	binary.LittleEndian.PutUint64(b[8:], 44)
	if ok() {
		t.Fatal("late")
	}
	if event(b[:292], 1, 3, 4, "/dev/nvidia0", 1, 41, 44) {
		t.Fatal("truncation")
	}
}

func TestDevice(t *testing.T) {
	if path != "/dev/nvidia0" {
		t.Fatal(path)
	}
	st := unix.Stat_t{Rdev: unix.Mkdev(195, 0), Mode: unix.S_IFCHR}
	if !isGPU(st) {
		t.Fatal("device")
	}
	for _, m := range []uint32{unix.S_IFREG, unix.S_IFLNK, unix.S_IFBLK} {
		st.Mode = m
		if isGPU(st) {
			t.Fatal("wrong file type")
		}
	}
	st.Mode = unix.S_IFCHR
	for _, d := range []uint64{unix.Mkdev(195, 1), unix.Mkdev(1, 3)} {
		st.Rdev = d
		if isGPU(st) {
			t.Fatal("wrong device")
		}
	}
}
