// A fixed-cadence TCP client for the R grid. It performs one connection attempt at every grid instant on the
// CLOCK_MONOTONIC of the node it runs on and reports the outcome of each attempt. It only talks to the private receiver.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func mono() int64 {
	var t syscall.Timespec
	if _, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&t)), 0); e != 0 {
		panic(e)
	}
	return int64(t.Sec)*1_000_000_000 + int64(t.Nsec)
}

func wait(until int64) {
	for {
		d := until - mono()
		if d <= 0 {
			return
		}
		if d > 2_000_000 {
			time.Sleep(time.Duration(d - 1_500_000))
		}
	}
}

func main() {
	if len(os.Args) != 4 {
		panic("usage: rgrid address period_ms count")
	}
	addr, e := net.ResolveTCPAddr("tcp4", os.Args[1])
	if e != nil || (addr.IP.String() != "10.44.1.30" && !addr.IP.IsLoopback()) {
		panic("expected private receiver")
	}
	period, _ := strconv.ParseInt(os.Args[2], 10, 64)
	count, _ := strconv.ParseInt(os.Args[3], 10, 64)
	period *= 1_000_000
	out := json.NewEncoder(os.Stdout)
	out.Encode(map[string]any{"ready": true, "pid": os.Getpid(), "mono": mono(), "period_ns": period, "count": count})
	in := bufio.NewScanner(os.Stdin)
	// One command: "start <delay_ms> <marker prefix>". The first attempt is delay_ms after the command is read.
	if !in.Scan() {
		return
	}
	fields := strings.Fields(in.Text())
	if len(fields) != 3 || fields[0] != "start" || len(fields[2]) > 60 || !strings.HasPrefix(fields[2], "rgr-") {
		panic("bad command")
	}
	delay, _ := strconv.ParseInt(fields[1], 10, 64)
	read := mono()
	first := read + delay*1_000_000
	out.Encode(map[string]any{"command": true, "read": read, "first": first})
	for i := int64(0); i < count; i++ {
		due := first + i*period
		wait(due)
		start := mono()
		marker := fmt.Sprintf("%s-%03d", fields[2], i)
		var err error
		ack := ""
		c, err := net.DialTimeout("tcp4", addr.String(), 400*time.Millisecond)
		if err == nil {
			c.SetDeadline(time.Now().Add(400 * time.Millisecond))
			_, err = fmt.Fprintln(c, marker)
			if err == nil {
				ack, err = bufio.NewReader(c).ReadString('\n')
				if err == nil && ack != marker+"\n" {
					err = fmt.Errorf("bad acknowledgement")
				}
			}
			c.Close()
		}
		end := mono()
		var code syscall.Errno
		if oe, ok := err.(*net.OpError); ok {
			if se, ok := oe.Err.(*os.SyscallError); ok {
				code, _ = se.Err.(syscall.Errno)
			}
		}
		out.Encode(map[string]any{"i": i, "due": due, "start": start, "end": end, "errno": int(code), "ok": err == nil, "marker": marker, "message": fmt.Sprint(err)})
	}
	out.Encode(map[string]any{"done": true, "mono": mono()})
}
