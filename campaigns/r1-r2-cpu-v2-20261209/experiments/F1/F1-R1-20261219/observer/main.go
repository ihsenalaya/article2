// Linux-only harness for one registered F1 block. A new copy of the audit
// object owns all tables. No pins, live policy updates, or LSM links.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

//go:embed agent.o
var audit []byte

//go:embed diagnostic.o
var diag []byte

type obj = map[string]any
type cell struct {
	Variant string `json:"variant"`
	Mode    string `json:"mode"`
}
type request struct {
	ID    string `json:"id"`
	Phase string `json:"phase"`
	Cells []cell `json:"cells"`
}

const generator = "/var/tmp/rg-f1/bin/generator"
const eventSize = 296

var calls = []string{"execve", "open", "openat", "connect"}

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func must(b bool, s string) {
	if !b {
		panic(s)
	}
}
func mono() int64 {
	var t unix.Timespec
	check(unix.ClockGettime(unix.CLOCK_MONOTONIC, &t))
	return t.Nano()
}
func read(p string) []byte { b, e := os.ReadFile(p); check(e); return b }
func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func stamp() obj {
	a := mono()
	u := time.Now().UnixNano()
	b := mono()
	return obj{"mono_ns": a, "realtime_ns": u, "end_ns": b}
}
func save(p string, b []byte) {
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	_, e = f.Write(b)
	check(e)
	check(f.Close())
}
func record(p string, v any) { b, e := json.Marshal(v); check(e); save(p, append(b, '\n')) }
func load(b []byte) *ebpf.Collection {
	s, e := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
	check(e)
	must(len(s.Programs) == 4, "expected four programs")
	for _, p := range s.Programs {
		must(p.Type == ebpf.TracePoint, "unexpected program type")
	}
	c, e := ebpf.NewCollection(s)
	check(e)
	return c
}
func attach(c *ebpf.Collection, prefix string, ls *[]link.Link) {
	for _, name := range calls {
		l, e := link.Tracepoint("syscalls", "sys_enter_"+name, c.Programs[prefix+name], nil)
		check(e)
		*ls = append(*ls, l)
	}
}
func info(c *ebpf.Collection) obj {
	ps := obj{}
	ms := obj{}
	for k, p := range c.Programs {
		i, e := p.Info()
		check(e)
		id, ok := i.ID()
		must(ok, "program id")
		ids, ok := i.MapIDs()
		must(ok, "map ids")
		ps[k] = obj{"id": id, "tag": i.Tag, "map_ids": ids, "name": i.Name, "type": i.Type.String()}
	}
	for k, m := range c.Maps {
		i, e := m.Info()
		check(e)
		id, ok := i.ID()
		must(ok, "map id")
		ms[k] = obj{"id": id, "type": i.Type.String(), "max": i.MaxEntries, "name": i.Name, "key_size": i.KeySize, "value_size": i.ValueSize}
	}
	return obj{"programs": ps, "maps": ms}
}
func stats(c *ebpf.Collection) obj {
	all := obj{}
	for k, p := range c.Programs {
		x, e := p.Stats()
		check(e)
		all[k] = obj{"run_time_ns": x.Runtime.Nanoseconds(), "run_cnt": x.RunCount, "recursion_misses": x.RecursionMisses}
	}
	return all
}
func counters(m *ebpf.Map) [][]uint64 {
	all := [][]uint64{}
	for i := uint32(0); i < 4; i++ {
		var a []uint64
		check(m.Lookup(i, &a))
		all = append(all, a)
	}
	return all
}
func state(c, prof *ebpf.Collection, id uint64) obj {
	s := obj{"stamp": stamp(), "counters": counters(c.Maps["event_counters"]), "programs": stats(c)}
	for _, k := range []string{"f1_exec_config", "cgroup_configs"} {
		var cfg [8]uint8
		e := c.Maps[k].Lookup(id, &cfg)
		if errors.Is(e, ebpf.ErrKeyNotExist) {
			s[k] = nil
		} else {
			check(e)
			s[k] = cfg
		}
	}
	if prof != nil {
		s["calls"] = counters(prof.Maps["f1_calls"])
	}
	return s
}
func runCell(c, prof *ebpf.Collection, r *ringbuf.Reader, job request, pos int) {
	cfg := job.Cells[pos-1]
	mode := cfg.Mode
	name := fmt.Sprintf("rg-f1-%s-%02d", job.ID, pos)
	cg := "/sys/fs/cgroup/" + name
	base := fmt.Sprintf("%02d-", pos)
	check(os.Mkdir(cg, 0755))
	removed := false
	defer func() {
		if !removed {
			_ = os.Remove(cg)
		}
	}()
	dir, e := os.Open(cg)
	check(e)
	defer dir.Close()
	var st syscall.Stat_t
	check(syscall.Fstat(int(dir.Fd()), &st))
	id := st.Ino
	must(id > 1 && len(read(cg+"/cgroup.procs")) == 0, "cgroup not empty")
	code := uint8(mode[1] - '0')
	// Defaults and empty exact-match tables match the default-deny audit
	// evaluation in the controlled experiment. Audit has no enforcement.
	entry := [8]uint8{0, 0, 0, 0, 0, code, 0, 0}
	if code >= 1 {
		check(c.Maps["f1_exec_config"].Update(id, entry, ebpf.UpdateNoExist))
	}
	if code >= 2 {
		check(c.Maps["cgroup_configs"].Update(id, entry, ebpf.UpdateNoExist))
	}
	if prof != nil {
		check(prof.Maps["f1_target"].Update(id, uint32(1), ebpf.UpdateNoExist))
	}
	// Per-cell preallocated capture. No formatting, I/O or compression in
	// the reader while a workload is timed.
	buf := make([]byte, 0, 65536*eventSize)
	done := make(chan error, 1)
	go func() {
		var rec ringbuf.Record
		for {
			err := r.ReadInto(&rec)
			if errors.Is(err, ringbuf.ErrFlushed) {
				done <- nil
				return
			}
			if err != nil {
				done <- err
				return
			}
			if len(rec.RawSample) != eventSize {
				done <- fmt.Errorf("event size %d", len(rec.RawSample))
				return
			}
			buf = append(buf, rec.RawSample...)
		}
	}()
	stdout, e := os.OpenFile(base+"stdout.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	stderr, e := os.OpenFile(base+"stderr.txt", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	n := 2000
	cmd := exec.CommandContext(ctx, generator, "--variant="+cfg.Variant, "--n="+strconv.Itoa(n))
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, UseCgroupFD: true, CgroupFD: int(dir.Fd()), Pdeathsig: syscall.SIGKILL}
	before := state(c, prof, id)
	began := mono()
	check(cmd.Start())
	pid := cmd.Process.Pid
	err := cmd.Wait()
	ended := mono()
	check(stdout.Close())
	check(stderr.Close())
	after := state(c, prof, id)
	check(r.Flush())
	select {
	case e := <-done:
		check(e)
	case <-time.After(5 * time.Second):
		panic("ring drain timeout")
	}
	if len(buf) != 0 {
		save(base+"events.bin", buf)
	}
	exit := cmd.ProcessState.ExitCode()
	if err != nil && exit != 1 {
		panic(err)
	}
	must(len(read(cg+"/cgroup.procs")) == 0, "live generator")
	if code >= 1 {
		check(c.Maps["f1_exec_config"].Delete(id))
	}
	if code >= 2 {
		check(c.Maps["cgroup_configs"].Delete(id))
	}
	if prof != nil {
		check(prof.Maps["f1_target"].Delete(id))
	}
	cleaned := state(c, prof, id)
	check(os.Remove(cg))
	removed = true
	_, err = os.Stat(cg)
	must(os.IsNotExist(err), "cleanup")
	record(base+"measurement.json", obj{"id": job.ID, "cell": cfg, "position": pos, "cgroup_id": id, "cgroup_path": "/" + name,
		"uid": 65534, "generator_pid": pid, "argv": cmd.Args, "exit": exit, "begin_ns": began, "end_ns": ended, "before": before, "after": after, "cleaned": cleaned, "cgroup_removed": true,
		"event_count": len(buf) / eventSize, "event_sha256": hash(buf), "stdout_sha256": hash(read(base + "stdout.json"))})
	fmt.Println("closed", pos, mode, cfg.Variant, pid)
}
func collect(j request) {
	profile := j.Phase == "profile" || j.Phase == "diagnostic"
	if profile {
		h, e := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
		check(e)
		defer h.Close()
	}
	var extra *ebpf.Collection
	if profile {
		extra = load(diag)
		defer extra.Close()
	}
	c := load(audit)
	defer c.Close()
	links := []link.Link{}
	defer func() {
		for _, l := range links {
			check(l.Close())
		}
	}()
	attach(c, "trace_", &links)
	if profile {
		attach(extra, "total_", &links)
	}
	reader, e := ringbuf.NewReader(c.Maps["events"])
	check(e)
	defer reader.Close()
	info0 := info(c)
	m := obj{"id": j.ID, "phase": j.Phase, "audit": info0, "stamp": stamp(), "program_stats_requested": profile, "event_size": eventSize,
		"observer_sha256": hash(read("/proc/self/exe")), "generator_sha256": hash(read(generator)), "audit_sha256": hash(audit), "diagnostic_sha256": hash(diag),
		"target_sha256": hash(read("/bin/true")), "boot": strings.TrimSpace(string(read("/proc/sys/kernel/random/boot_id"))), "kernel": strings.TrimSpace(string(read("/proc/sys/kernel/osrelease")))}
	if profile {
		m["diagnostic"] = info(extra)
	}
	record("attached.json", m)
	for i := range j.Cells {
		runCell(c, extra, reader, j, i+1)
	}
	record("end.json", obj{"stamp": stamp(), "audit": info(c), "stats": stats(c), "counters": counters(c.Maps["event_counters"])})
}
func main() {
	var req request
	check(json.NewDecoder(os.Stdin).Decode(&req))
	must(regexp.MustCompile("^[a-z][0-9]{2}-[0-9a-f]{12}$").MatchString(req.ID), "invalid identifier")
	must(req.Phase == "pilot" || req.Phase == "primary" || req.Phase == "profile" || req.Phase == "diagnostic", "phase")
	unique := map[cell]bool{}
	for _, v := range req.Cells {
		must(v.Variant == "original" || v.Variant == "inherited", "variant")
		must(regexp.MustCompile("^C[0123]$").MatchString(v.Mode) && !unique[v], "mode or repeated cell")
		unique[v] = true
	}
	must(len(unique) == 8, "incomplete block")
	cwd, e := os.Getwd()
	check(e)
	must(cwd == filepath.Join("/var/tmp/rg-f1/data", req.ID), "output directory")
	collect(req)
	record("detached.json", stamp())
}
