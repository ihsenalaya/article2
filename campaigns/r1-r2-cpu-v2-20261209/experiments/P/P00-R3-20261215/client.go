// A single long-lived benign client. Only the two fixed workload actions are supported.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func mono() int64 {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t); err != nil {
		panic(err)
	}
	return t.Nano()
}
func main() {
	if len(os.Args) != 2 {
		panic("expected address")
	}
	addr, e := net.ResolveTCPAddr("tcp4", os.Args[1])
	if e != nil || (addr.IP.String() != "10.44.1.30" && !addr.IP.IsLoopback()) {
		panic("expected private receiver")
	}
	out := json.NewEncoder(os.Stdout)
	out.Encode(map[string]any{"ready": true, "pid": os.Getpid(), "mono": mono()})
	s := bufio.NewScanner(os.Stdin)
	for s.Scan() {
		marker := s.Text()
		if len(marker) > 80 || !strings.HasPrefix(marker, "rgp-") {
			return
		}
		start := mono()
		var err error
		if strings.HasSuffix(marker, "-exec") {
			var pid int
			pid, err = syscall.ForkExec("/bin/true", []string{"true"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
			if err == nil {
				var status syscall.WaitStatus
				_, err = syscall.Wait4(pid, &status, 0, nil)
				if err == nil && status != 0 {
					err = fmt.Errorf("exit %d", status)
				}
			}
		} else {
			var c net.Conn
			c, err = net.DialTimeout("tcp4", addr.String(), 2*time.Second)
			if err == nil {
				c.SetDeadline(time.Now().Add(2 * time.Second))
				_, err = fmt.Fprintln(c, marker)
				if err == nil {
					var ack string
					ack, err = bufio.NewReader(c).ReadString('\n')
					if err == nil && ack != marker+"\n" {
						err = errors.New("bad acknowledgement")
					}
				}
				c.Close()
			}
		}
		end := mono()
		var code syscall.Errno
		errors.As(err, &code)
		out.Encode(map[string]any{"pid": os.Getpid(), "marker": marker, "start": start, "end": end, "errno": int(code), "ok": err == nil, "message": fmt.Sprint(err)})
	}
}
