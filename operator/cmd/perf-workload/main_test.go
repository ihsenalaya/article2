package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestMixedWorkloadUsesLiveListenerAndCountsEachClass(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan int, 1)
	go func() {
		accepted := 0
		for accepted < 10 {
			conn, err := listener.Accept()
			if err != nil {
				break
			}
			accepted++
			conn.Close()
		}
		done <- accepted
	}()
	oldNet, oldFile := networkTarget, fileTarget
	defer func() { networkTarget, fileTarget = oldNet, oldFile }()
	networkTarget = listener.Addr().String()
	fileTarget = filepath.Join(t.TempDir(), "allowed")
	if err := os.WriteFile(fileTarget, []byte("expected workload data"), 0600); err != nil {
		t.Fatal(err)
	}
	r := runWorker("mixed", 30, 0, true)
	if r.NErrors != 0 || r.NCompleted != 30 {
		t.Fatalf("unexpected operation failure: %+v", r)
	}
	for _, op := range []string{"exec", "file", "network"} {
		if r.ClassCounts[op].Attempted != 10 || r.ClassCounts[op].Succeeded != 10 {
			t.Fatalf("bad per-class count: %+v", r)
		}
	}
	if accepted := <-done; accepted != 10 {
		t.Fatalf("listener observed %d connections", accepted)
	}
	if r.CPUTotalSeconds == nil || r.USecPerOp == nil {
		t.Fatal("single-process CPU measurement missing")
	}
	concurrent := runWorker("file", 10, 0, false)
	if concurrent.CPUTotalSeconds != nil || concurrent.USecPerOp != nil {
		t.Fatal("per-goroutine CPU must be unavailable, not overlapping process windows")
	}
}
