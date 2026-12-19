package main

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"sort"
	"strings"
)

// No agent map, helper daemon or host tracing setting is shared. The target
// is disabled until the controller hands over an already-held, verified leaf.
// The bounded hash is an append-only journal, never a lossy LRU. A collision,
// allocation failure or name read failure increments Dropped. Any loss is fatal.
type totals struct{ Leaf, Generated, Dropped uint64 }
type record struct {
	Time, PIDTID, Leaf, Kind uint64
	Comm                     [16]byte
	File                     [192]byte
}
type sensor struct {
	counts, events *ebpf.Map
	links          []link.Link
}

func offsets() (int16, int32, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return 0, 0, err
	}
	var def *btf.Typedef
	if err = spec.TypeByName("btf_trace_sched_process_exec", &def); err != nil {
		return 0, 0, err
	}
	ptr, ok := btf.UnderlyingType(def.Type).(*btf.Pointer)
	if !ok {
		return 0, 0, errors.New("unexpected tracepoint type")
	}
	f, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok || len(f.Params) < 2 {
		return 0, 0, errors.New("unexpected tracepoint signature")
	}
	// The BTF typedef begins with the internal callback argument. The raw
	// tracepoint context begins with the first real argument.
	for i, p := range f.Params[1:] {
		ptr, ok := btf.UnderlyingType(p.Type).(*btf.Pointer)
		if !ok {
			continue
		}
		s, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
		if !ok || s.Name != "linux_binprm" {
			continue
		}
		for _, m := range s.Members {
			if m.Name == "filename" && m.Offset%8 == 0 {
				if _, ok := btf.UnderlyingType(m.Type).(*btf.Pointer); ok {
					return int16(8 * i), int32(m.Offset.Bytes()), nil
				}
			}
		}
	}
	return 0, 0, errors.New("kernel lacks an inspectable exec filename")
}

func instructions(countFD, eventFD int, kind int32, arg int16, file int32) asm.Instructions {
	const base = -256 // layout of record
	p := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.StoreImm(asm.R10, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, countFD), asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(), asm.JEq.Imm(asm.R0, 0, "end"), asm.Mov.Reg(asm.R7, asm.R0),
		asm.FnGetCurrentCgroupId.Call(), asm.JEq.Imm(asm.R0, 0, "end"),
		asm.LoadMem(asm.R1, asm.R7, 0, asm.DWord), asm.JNE.Reg(asm.R0, asm.R1, "end"),
		asm.StoreMem(asm.R10, base+16, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R1, 1), asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, 8),
		asm.FnKtimeGetNs.Call(), asm.StoreMem(asm.R10, base, asm.R0, asm.DWord),
		asm.FnGetCurrentPidTgid.Call(), asm.StoreMem(asm.R10, base+8, asm.R0, asm.DWord),
		asm.Mov.Imm(asm.R1, kind), asm.StoreMem(asm.R10, base+24, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0),
	}
	for i := int16(base + 32); i < base+240; i += 8 {
		p = append(p, asm.StoreMem(asm.R10, i, asm.R0, asm.DWord))
	}
	p = append(p,
		asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, base+32), asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(), asm.JNE.Imm(asm.R0, 0, "drop"))
	if kind == 1 {
		p = append(p,
			asm.LoadMem(asm.R3, asm.R6, arg, asm.DWord), asm.Add.Imm(asm.R3, file),
			asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -16), asm.Mov.Imm(asm.R2, 8),
			asm.FnProbeReadKernel.Call(), asm.JNE.Imm(asm.R0, 0, "drop"),
			asm.LoadMem(asm.R3, asm.R10, -16, asm.DWord), asm.Mov.Reg(asm.R1, asm.R10),
			asm.Add.Imm(asm.R1, base+48), asm.Mov.Imm(asm.R2, 192),
			asm.FnProbeReadKernelStr.Call(), asm.JEq.Imm(asm.R0, 0, "drop"),
			asm.JGE.Imm(asm.R0, 192, "drop")) // unsigned catches negatives and truncation
	}
	return append(p,
		asm.LoadMapPtr(asm.R1, eventFD),
		asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, base),
		asm.Mov.Reg(asm.R3, asm.R2), asm.Mov.Imm(asm.R4, 1), // BPF_NOEXIST
		asm.FnMapUpdateElem.Call(), asm.JEq.Imm(asm.R0, 0, "end"),
		asm.Mov.Imm(asm.R1, 1).WithSymbol("drop"), asm.AddAtomic.Mem(asm.R7, asm.R1, asm.DWord, 16),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("end"), asm.Return())
}

func (s *sensor) attach() error {
	off, arg, err := offsets()
	if err != nil {
		return err
	}
	s.counts, err = ebpf.NewMap(&ebpf.MapSpec{Name: "rg_ob_counts", Type: ebpf.Array, KeySize: 4, ValueSize: 24, MaxEntries: 1})
	if err != nil {
		return err
	}
	s.events, err = ebpf.NewMap(&ebpf.MapSpec{Name: "rg_ob_events", Type: ebpf.Hash, KeySize: 16, ValueSize: 240, MaxEntries: 32768})
	if err != nil {
		return err
	}
	for _, kind := range []int32{1, 2} {
		name := map[int32]string{1: "exec", 2: "exit"}[kind]
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "rg_ob_" + name, Type: ebpf.RawTracepoint, License: "GPL", Instructions: instructions(s.counts.FD(), s.events.FD(), kind, off, arg)})
		if err != nil {
			return fmt.Errorf("%s: %+v", name, err)
		}
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_" + name, Program: prog})
		prog.Close()
		if err != nil {
			return err
		}
		s.links = append(s.links, l)
	}
	return nil
}
func (s *sensor) detach() error {
	var err error
	for _, l := range s.links {
		err = errors.Join(err, l.Close())
	}
	s.links = nil
	return err
}
func (s *sensor) close() {
	s.detach()
	if s.counts != nil {
		s.counts.Close()
	}
	if s.events != nil {
		s.events.Close()
	}
}
func (s *sensor) arm(leaf uint64) error {
	if leaf == 0 || len(s.links) != 2 {
		return errors.New("unarmed observer")
	}
	return s.counts.Put(uint32(0), totals{Leaf: leaf})
}
func (s *sensor) drain(r *result) ([]event, error) {
	if err := s.detach(); err != nil {
		return nil, err
	}
	var counts totals
	if err := s.counts.Lookup(uint32(0), &counts); err != nil {
		return nil, err
	}
	if counts.Leaf != r.Leaf {
		return nil, errors.New("observer target changed")
	}
	r.Generated = counts.Generated
	r.Dropped = counts.Dropped
	var records []event
	it := s.events.Iterate()
	var k [2]uint64
	var v record
	for it.Next(&k, &v) {
		if k[0] != v.Time || k[1] != v.PIDTID || v.Leaf != r.Leaf || (v.Kind != 1 && v.Kind != 2) {
			return records, errors.New("bad record")
		}
		x := event{NS: v.Time, PID: int(v.PIDTID >> 32), TID: int(uint32(v.PIDTID)), Leaf: v.Leaf, Kind: "exit", Comm: string(bytes.TrimRight(v.Comm[:], "\x00"))}
		if v.Kind == 1 {
			x.Kind = "exec"
			x.File = strings.SplitN(string(v.File[:]), "\x00", 2)[0]
		}
		records = append(records, x)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].NS < records[j].NS })
	return records, it.Err()
}
