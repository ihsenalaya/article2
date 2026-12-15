//go:build linux && amd64

// Runs only as PID 1 of the disposable QCPU initramfs.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/loader"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func read(path string) string {
	data, err := os.ReadFile(path)
	must(err)
	return strings.TrimSpace(string(data))
}

func logRow(row map[string]any) {
	raw, err := json.Marshal(row)
	must(err)
	fmt.Printf("QCPU %s\n", raw)
}

type hook struct {
	Name    string `json:"name"`
	Tag     string `json:"tag"`
	Link    uint32 `json:"link"`
	Program uint32 `json:"program"`
}

func links() []hook {
	hooks := []hook{}
	var it link.Iterator
	for it.Next() {
		li, err := it.Link.Info()
		must(err)
		p, err := ebpf.NewProgramFromID(li.Program)
		must(err)
		info, err := p.Info()
		must(err)
		must(p.Close())
		if info.Type == ebpf.LSM {
			hooks = append(hooks, hook{info.Name, info.Tag, uint32(li.ID), uint32(li.Program)})
		}
	}
	must(it.Err())
	return hooks
}

// This two-instruction control is only loaded and closed. It is never attached.
func probe(phase string) {
	hooks := links()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "qcpu_control", Type: ebpf.SocketFilter,
		License: "GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	row := map[string]any{"phase": phase, "links": hooks, "success": err == nil, "eperm": errors.Is(err, syscall.EPERM)}
	if err != nil {
		row["error"] = err.Error()
	} else {
		must(p.Close())
	}
	logRow(row)
}

func main() {
	if os.Getpid() != 1 || !strings.Contains(" "+read("/proc/cmdline")+" ", " qcpu.disposable=1 ") ||
		read("/sys/class/dmi/id/product_name") != "QCPU disposable" {
		panic("Requires disposable QCPU guest")
	}
	defer func() {
		if err := recover(); err != nil {
			fmt.Printf("QCPU_ERROR %.350v\n", err)
		}
		syscall.Sync()
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	kernel := read("/proc/sys/kernel/osrelease")
	lsms := read("/sys/kernel/security/lsm")
	logRow(map[string]any{"phase": "boot", "kernel": kernel, "lsms": lsms})
	if kernel != "6.8.0-1064-azure" || !strings.Contains(","+lsms+",", ",bpf,") {
		panic("unexpected kernel")
	}
	agent, err := loader.Load(lsmdetect.ModeEnforce)
	must(err)
	probe("before")
	must(agent.EnableBPFLock())
	probe("engaged")
	events := make(chan bpfobjs.AgentEvent, 8)
	failed := make(chan error, 1)
	go func() {
		failed <- agent.ReadEvents(func(e bpfobjs.AgentEvent) {
			if e.Type == 5 && e.Tgid == 1 {
				events <- e
			}
		})
	}()
	select {
	case event := <-events:
		logRow(map[string]any{"phase": "event", "type": event.Type, "decision": event.Decision,
			"tgid": event.Tgid, "mode": event.HookMode, "timestamp_ns": event.TimestampNs})
	case err := <-failed:
		panic(fmt.Sprintf("event reader stopped: %v", err))
	case <-time.After(8 * time.Second):
		logRow(map[string]any{"phase": "event_timeout"})
	}
	must(agent.Close())
	time.Sleep(time.Second)
	probe("released")
	logRow(map[string]any{"phase": "complete"})
}
