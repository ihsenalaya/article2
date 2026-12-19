// rg-observer records only a dedicated test leaf. The supported production
// interface is Linux amd64 with cgroup v2 and kernel BTF.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type target struct {
	PID                int
	LeafID, StartTicks uint64
	Path               string
}
type result struct {
	Complete    bool   `json:"complete"`
	Simulated   bool   `json:"simulated"`
	PID         int    `json:"pid"`
	Leaf        uint64 `json:"leaf"`
	Boot        string `json:"boot"`
	Exe         string `json:"exe"`
	StartTicks  uint64 `json:"start_ticks"`
	Start       uint64 `json:"start_ns"`
	End         uint64 `json:"end_ns"`
	Generated   uint64 `json:"generated"`
	Dropped     uint64 `json:"dropped"`
	Recorded    uint64 `json:"recorded"`
	Execs       int    `json:"exec_count"`
	LeaderExits int    `json:"leader_exits"`
	Withdrawn   bool   `json:"withdrawn"`
	Error       string `json:"error,omitempty"`
}
type event struct {
	NS   uint64 `json:"monotonic_ns"`
	PID  int    `json:"pid"`
	TID  int    `json:"tid"`
	Leaf uint64 `json:"leaf"`
	Kind string `json:"kind"`
	Comm string `json:"comm"`
	File string `json:"filename,omitempty"`
}

func now() uint64 {
	var ts unix.Timespec
	if e := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); e != nil {
		panic(e)
	}
	return uint64(ts.Nano())
}
func publish(dir, name string, values ...any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, v := range values {
		if err := enc.Encode(v); err != nil {
			return err
		}
	}
	dst := filepath.Join(dir, name)
	f, e := os.OpenFile(dst+".part", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(buf.Bytes())
	e = errors.Join(e, f.Sync(), f.Close())
	if e != nil {
		return e
	}
	return os.Rename(dst+".part", dst)
}

func verifyTarget(t target) (string, string, error) {
	fail := errors.New("changed PID, executable or cgroup")
	if t.PID <= 1 || t.LeafID < 2 || t.StartTicks == 0 {
		return "", "", fail
	}
	proc := fmt.Sprintf("/proc/%d", t.PID)
	raw, e := os.ReadFile(proc + "/stat")
	if e != nil {
		return "", "", e
	}
	end := strings.LastIndexByte(string(raw), ')')
	fields := strings.Fields(string(raw[end+1:]))
	if end < 0 || len(fields) < 20 || fields[19] != strconv.FormatUint(t.StartTicks, 10) {
		return "", "", fail
	}
	exe, e := os.Readlink(proc + "/exe")
	if e != nil {
		return "", "", e
	}
	groups, e := os.ReadFile(proc + "/cgroup")
	if e != nil {
		return "", "", e
	}
	path := strings.TrimSpace(string(groups))
	if !strings.HasPrefix(path, "0::/") || strings.Contains(path, "\n") || filepath.Clean(path[3:]) != path[3:] || path == "0::/" {
		return "", "", fail
	}
	path = filepath.Join("/sys/fs/cgroup", path[3:])
	info, e := os.Stat(path)
	if e != nil || info.Sys().(*syscall.Stat_t).Ino != t.LeafID || (t.Path != "" && t.Path != path) {
		return "", "", fail
	}
	raw, e = os.ReadFile(filepath.Join(path, "cgroup.procs"))
	if e != nil {
		return "", "", e
	}
	if strings.TrimSpace(string(raw)) != strconv.Itoa(t.PID) {
		return "", "", errors.New("ambiguous pending leaf")
	}
	return path, exe, nil
}

func observe(dir string, deadline time.Time, t target, r *result) ([]event, error) {
	var s sensor
	defer s.close()
	if e := s.attach(); e != nil {
		return nil, e
	}
	if e := publish(dir, "attached.json", map[string]any{"boot": r.Boot, "attached_ns": now()}); e != nil {
		return nil, e
	}
	if t.PID == 0 {
		for {
			if time.Now().After(deadline) {
				return nil, errors.New("no target before deadline")
			}
			raw, e := os.ReadFile(filepath.Join(dir, "target.json"))
			if e == nil {
				if e = json.Unmarshal(raw, &t); e != nil {
					return nil, e
				}
				break
			}
			if !os.IsNotExist(e) {
				return nil, e
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	path, exe, e := verifyTarget(t)
	if e != nil {
		return nil, e
	}
	r.PID = t.PID
	r.StartTicks = t.StartTicks
	r.Leaf = t.LeafID
	r.Exe = exe
	r.Start = now()
	if e = s.arm(t.LeafID); e != nil {
		return nil, e
	}
	second, exe2, e := verifyTarget(t)
	if e != nil || second != path || exe2 != exe {
		return nil, errors.New("target changed while arming")
	}
	if e = publish(dir, "ready.json", r); e != nil {
		return nil, e
	}
	for {
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			r.Withdrawn = true
			break
		}
		if err != nil {
			e = err
			break
		}
		if info.Sys().(*syscall.Stat_t).Ino != r.Leaf {
			e = errors.New("leaf replaced")
			break
		}
		if time.Now().After(deadline) {
			e = errors.New("leaf did not disappear")
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.End = now()
	data, err := s.drain(r)
	return data, errors.Join(e, err)
}

func assess(r *result, data []event) error {
	r.Recorded = uint64(len(data))
	for _, x := range data {
		if x.NS < r.Start || x.NS > r.End || x.Leaf != r.Leaf || x.PID <= 0 || x.TID <= 0 {
			return errors.New("event outside monitored interval")
		}
		switch x.Kind {
		case "exec":
			if x.File == "" {
				return errors.New("unresolved exec")
			}
			r.Execs++
		case "exit":
			if x.PID == r.PID && x.TID == r.PID {
				r.LeaderExits++
			}
		default:
			return errors.New("invalid event kind")
		}
	}
	if !r.Withdrawn || r.LeaderExits != 1 || r.Generated != r.Recorded || r.Dropped != 0 {
		return errors.New("incomplete coverage or event loss")
	}
	return nil
}

func run() error {
	dir := flag.String("out", "", "new private evidence directory")
	seconds := flag.Int("seconds", 900, "observer deadline including target wait")
	simulated := flag.String("simulate", "", "CPU only, allow or deny")
	var t target
	flag.IntVar(&t.PID, "pid", 0, "pending host PID, or 0 for target.json")
	flag.Uint64Var(&t.LeafID, "id", 0, "pending leaf ID")
	flag.Uint64Var(&t.StartTicks, "ticks", 0, "pending process start ticks")
	flag.Parse()
	if *dir == "" || *seconds < 1 || *seconds > 10800 || flag.NArg() != 0 {
		return errors.New("invalid options")
	}
	if err := os.Mkdir(*dir, 0700); err != nil {
		return err
	}
	b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	r := result{Boot: strings.TrimSpace(string(b)), Simulated: *simulated != ""}
	var rows []event
	if r.Simulated {
		rows, e = simulate(*dir, *simulated, &r)
	} else {
		rows, e = observe(*dir, time.Now().Add(time.Duration(*seconds)*time.Second), t, &r)
	}
	var values []any
	for _, x := range rows {
		values = append(values, x)
	}
	e = errors.Join(e, assess(&r, rows), publish(*dir, "events.jsonl", values...))
	r.Complete = e == nil
	if e != nil {
		r.Error = e.Error()
	}
	return errors.Join(e, publish(*dir, "result.json", r))
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
