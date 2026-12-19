// E9 observes the existing reconciliation pass without changing scheduling.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type cycleKey struct{}
type cycleTransport struct{ http.RoundTripper }

func e9Wrap(rt http.RoundTripper) http.RoundTripper { return cycleTransport{rt} }

// Keep client-go's WrappedRoundTripper utility able to reach the original TLS transport.
func (t cycleTransport) WrappedRoundTripper() http.RoundTripper { return t.RoundTripper }

func (t cycleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if c, ok := req.Context().Value(cycleKey{}).(*atomic.Uint64); ok {
		c.Add(1)
	}
	return t.RoundTripper.RoundTrip(req)
}

func e9Mono() int64 {
	var t unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &t) != nil {
		return -1
	}
	return t.Nano()
}

func e9Begin(ctx context.Context, w io.Writer) (context.Context, func()) {
	c := new(atomic.Uint64)
	ctx = context.WithValue(ctx, cycleKey{}, c)
	start := e9Mono()
	return ctx, func() {
		end := e9Mono()
		duration := end - start
		if start < 0 || end < start {
			duration = -1
		}
		fmt.Fprintf(w, "E9CYCLE {\"end_ns\":%d,\"duration_ns\":%d,\"api_calls\":%d}\n", end, duration, c.Load())
	}
}
