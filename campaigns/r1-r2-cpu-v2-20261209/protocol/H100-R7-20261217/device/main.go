package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

//go:embed agent_x86_bpfel.o
var object []byte

const digest = "b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83"

var unit = regexp.MustCompile("^rgh0device[0-9a-f]{16}$")

type record map[string]any

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func need(ok bool, why string) {
	if !ok {
		panic(why)
	}
}
func log(x record) { must(json.NewEncoder(os.Stdout).Encode(x)) }
func read(path string) string {
	b, e := os.ReadFile(path)
	must(e)
	return strings.TrimSpace(string(b))
}
func mono() uint64 {
	var t unix.Timespec
	must(unix.ClockGettime(unix.CLOCK_MONOTONIC, &t))
	return uint64(t.Nano())
}
func config() [8]byte { return [8]byte{1, 1, 1, 1, 1, 0, 0, 0} }
func key(cg uint64, path string) [2]uint64 {
	h := fnv.New64a()
	h.Write([]byte(path))
	return [2]uint64{cg, h.Sum64()}
}
func spec() *ebpf.CollectionSpec {
	need(fmt.Sprintf("%x", sha256.Sum256(object)) == digest, "object SHA256")
	s, e := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	must(e)
	for n := range s.Programs {
		if n != "lsm_file_open" {
			delete(s.Programs, n)
		}
	}
	p := s.Programs["lsm_file_open"]
	need(p != nil && p.Type == ebpf.LSM && p.AttachTo == "file_open" && p.AttachType == ebpf.AttachLSMMac, "program")
	shapes := map[string][2]uint32{"cgroup_configs": {8, 8}, "file_rules": {16, 8}, "events": {0, 0}, "event_counters": {4, 8}}
	for n, m := range s.Maps {
		if _, ok := shapes[n]; !ok {
			delete(s.Maps, n)
		} else {
			need(m.Pinning == ebpf.PinNone, "pinned map")
		}
	}
	for n, shape := range shapes {
		m := s.Maps[n]
		need(m != nil && m.KeySize == shape[0] && m.ValueSize == shape[1], "map "+n)
	}
	for n := range s.Variables {
		need(n == "unused_event", "unexpected BPF global")
		delete(s.Variables, n)
	}
	for _, ins := range p.Instructions {
		if ins.IsLoadFromMap() && ins.Reference() != "" {
			need(s.Maps[ins.Reference()] != nil, "unexpected map reference")
		}
	}
	return s
}
func identity(name string) uint64 {
	need(unit.MatchString(name), "unit name")
	cg := "/system.slice/" + name + ".service"
	need(read("/proc/self/cgroup") == "0::"+cg, "requires dedicated systemd cgroup v2")
	d := "/sys/fs/cgroup" + cg
	need(read(d+"/cgroup.procs") == fmt.Sprint(os.Getpid()), "unexpected cgroup participant")
	var st unix.Stat_t
	must(unix.Stat(d, &st))
	need(st.Ino > 1, "bad cgroup")
	return st.Ino
}

const path = "/dev/nvidia0"

func isGPU(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && unix.Major(st.Rdev) == 195 && unix.Minor(st.Rdev) == 0
}
func deviceID() [3]uint64 {
	var st unix.Stat_t
	must(unix.Lstat(path, &st))
	need(isGPU(st), "expected /dev/nvidia0 character device 195:0")
	return [3]uint64{st.Dev, st.Ino, st.Rdev}
}
func open() error {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e == nil {
		must(unix.Close(fd))
	}
	return e
}
func event(b []byte, cg uint64, tid, pid int, path string, deny byte, first, last uint64) bool {
	if len(b) != 296 {
		return false
	}
	le := binary.LittleEndian
	ts := le.Uint64(b[8:])
	return le.Uint64(b) == cg && ts >= first && ts <= last && le.Uint32(b[16:]) == uint32(tid) && le.Uint32(b[20:]) == uint32(pid) && b[24] == 4 && b[25] == deny && b[26] == 1 && bytes.Equal(bytes.SplitN(b[36:292], []byte{0}, 2)[0], []byte(path))
}
func active(s *ebpf.CollectionSpec, name string) {
	runtime.LockOSThread()
	need(os.Geteuid() == 0, "host root required")
	cg := identity(name)
	need(strings.Contains(","+read("/sys/kernel/security/lsm")+",", ",bpf,"), "BPF-LSM inactive")
	dev := deviceID()
	must(open())
	pid, tid := os.Getpid(), unix.Gettid()
	log(record{"baseline": "opened", "device": path, "dev_inode_rdev": dev, "pid": pid, "tid": tid, "leaf": cg, "boot": read("/proc/sys/kernel/random/boot_id")})
	c, e := ebpf.NewCollection(s)
	must(e)
	defer c.Close()
	cfg, files := c.Maps["cgroup_configs"], c.Maps["file_rules"]
	rb, e := ringbuf.NewReader(c.Maps["events"])
	must(e)
	defer rb.Close()
	l, e := link.AttachLSM(link.LSMOptions{Program: c.Programs["lsm_file_open"]})
	must(e)
	defer func() {
		if l != nil {
			l.Close()
		}
	}()
	li, e := l.Info()
	must(e)
	need(li.ID != 0, "link ID")
	log(record{"link": li.ID, "program": li.Program, "hook": "file_open", "config": config()})
	need(cg == identity(name), "cgroup changed")
	k := key(cg, path)
	must(cfg.Update(cg, config(), ebpf.UpdateNoExist))
	var current [8]byte
	must(cfg.Lookup(cg, &current))
	need(current == config(), "config readback")
	for i, v := range []byte{1, 0, 1} {
		rule := [8]byte{v}
		flag := ebpf.UpdateExist
		if i == 0 {
			flag = ebpf.UpdateNoExist
		}
		must(files.Update(k, rule, flag))
		must(files.Lookup(k, &current))
		need(current == rule, "rule readback")
		need(deviceID() == dev, "device identity changed")
		t0 := mono()
		err := open()
		t1 := mono()
		errno := 0
		if err != nil {
			errno = int(err.(unix.Errno))
		}
		log(record{"call": i, "allow": v, "errno": errno, "start_ns": t0, "end_ns": t1, "result": fmt.Sprint(err)})
		rb.SetDeadline(time.Now().Add(time.Second))
		r, e := rb.Read()
		must(e)
		need(event(r.RawSample, cg, tid, pid, path, 1-v, t0, t1), "event mismatch")
		log(record{"call": i, "event_type": r.RawSample[24], "event": "DEVICE_OPEN", "decision": r.RawSample[25], "hook_mode": r.RawSample[26], "kernel_ns": binary.LittleEndian.Uint64(r.RawSample[8:]), "attributed": true})
		need((v == 1 && err == nil) || (v == 0 && err == unix.EPERM), "unexpected open result")
	}
	must(cfg.Delete(cg))
	must(files.Delete(k))
	need(errors.Is(cfg.Lookup(cg, &current), ebpf.ErrKeyNotExist) && errors.Is(files.Lookup(k, &current), ebpf.ErrKeyNotExist), "cleanup")
	must(l.Close())
	l = nil
	need(cg == identity(name), "changed cgroup")
	need(deviceID() == dev, "device identity changed")
	must(open())
	need(deviceID() == dev, "device changed")
	var totals [3]uint64
	for i := range totals {
		var vals []uint64
		must(c.Maps["event_counters"].Lookup(uint32(i), &vals))
		for _, n := range vals {
			totals[i] += n
		}
	}
	log(record{"detached": true, "maps_clean": true, "after": "opened", "generated_emitted_dropped": totals})
	need(totals == [3]uint64{3, 3, 0}, "unexpected counts")
}
func main() {
	defer func() {
		if x := recover(); x != nil {
			log(record{"pass": false, "error": fmt.Sprint(x)})
			os.Exit(1)
		}
	}()
	time.AfterFunc(15*time.Second, func() { os.Exit(124) })
	s := spec()
	log(record{"object_sha256": digest, "programs": len(s.Programs), "maps": len(s.Maps)})
	if len(os.Args) == 1 {
		log(record{"offline_only": true, "attached": false})
		return
	}
	need(len(os.Args) == 3 && os.Args[1] == "--device-dedicated", "invalid arguments")
	active(s, os.Args[2])
	log(record{"pass": true, "scope": "/dev/nvidia0 O_RDONLY open and close only"})
}
