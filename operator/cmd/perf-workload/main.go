// Command perf-workload runs a controlled, fixed-count loop of one
// monitored operation type (exec, file-open, or network-connect) and
// reports precise wall-clock and CPU-time cost for Task 09 (Experiment F,
// event-dependent performance cost). It has no Kubernetes API dependency
// at all -- whether a run is "ON" (RuntimeGuard actively tracking this
// pod's cgroup) or "OFF" (untracked) is controlled entirely by the
// harness deciding whether to mint/apply a RuntimeSecurityPolicy for this
// pod before invoking this binary (see
// artifacts/experiments/performance/scripts/lib.sh), not by anything
// this binary does.
//
// CPU time is read via getrusage(RUSAGE_SELF) and getrusage(RUSAGE_CHILDREN)
// deltas, summed: the exec operation's traced syscall (execve) runs in a
// forked child's context, so RUSAGE_SELF alone would miss it, while
// file/network operations run entirely in this process's own context, so
// RUSAGE_CHILDREN stays ~0 for those -- summing both is correct and
// uniform across operation types without per-op special-casing.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Roadmap V2 §2: retain the existing operations, with a real, configurable
// network destination and a deterministic mixed cycle. Set before workers
// start; these values are read-only during a run.
var networkTarget = "127.0.0.1:1"
var fileTarget = "/etc/hostname"
var execTarget = "/bin/true"
var mixedCycle = []string{"exec", "file", "network"}

type classCount struct {
	Attempted int `json:"attempted"`
	Succeeded int `json:"succeeded"`
	Errors    int `json:"errors"`
}

func rusageDelta(kind int) (userSec, sysSec float64, err error) {
	var ru syscall.Rusage
	if err = syscall.Getrusage(kind, &ru); err != nil {
		return 0, 0, err
	}
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6,
		float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6, nil
}

type cpuUsage struct {
	user, system float64
}

func readCPUUsage() (cpuUsage, error) {
	selfUser, selfSystem, err := rusageDelta(syscall.RUSAGE_SELF)
	if err != nil {
		return cpuUsage{}, fmt.Errorf("read process CPU: %w", err)
	}
	childUser, childSystem, err := rusageDelta(syscall.RUSAGE_CHILDREN)
	if err != nil {
		return cpuUsage{}, fmt.Errorf("read waited child CPU: %w", err)
	}
	return cpuUsage{user: selfUser + childUser, system: selfSystem + childSystem}, nil
}

func runOnce(op string) error {
	switch op {
	case "exec":
		// Explicitly inherit the runner's own already-open FDs. With these
		// left nil, Go's os/exec opens /dev/null separately for each of
		// Stdin/Stdout/Stderr before forking -- real openat() syscalls
		// inside THIS pod's own monitored cgroup, which the audit-mode
		// trace_open/trace_openat tracepoints record as extra FILE_OPEN
		// events on top of the one EXEC event actually under test. Found
		// via Task 09's f3-event-drop-check anomaly (exec's
		// incorporated_count was ~19x n; file/network, which never call
		// exec.Command, were clean ~1x) -- the same root cause already
		// identified and fixed for cmd/g1-runner in Task 10.
		cmd := exec.Command(execTarget)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	case "file":
		f, err := os.Open(fileTarget)
		if err != nil {
			return err
		}
		var buf [64]byte
		_, _ = f.Read(buf[:])
		return f.Close()
	case "network":
		conn, err := net.DialTimeout("tcp", networkTarget, 500*time.Millisecond)
		if err != nil {
			return err
		}
		return conn.Close()
	default:
		return fmt.Errorf("unknown op %q", op)
	}
}

type result struct {
	ClassCounts        map[string]classCount `json:"class_counts"`
	NetworkTarget      string                `json:"network_target"`
	Op                 string                `json:"op"`
	N                  int                   `json:"n"`
	Worker             int                   `json:"worker"`
	NCompleted         int                   `json:"n_completed"`
	NErrors            int                   `json:"n_errors"`
	WallSeconds        float64               `json:"wall_seconds"`
	CPUUserSeconds     *float64              `json:"cpu_user_seconds"`
	CPUSysSeconds      *float64              `json:"cpu_sys_seconds"`
	CPUTotalSeconds    *float64              `json:"cpu_total_seconds"`
	OpsPerSecond       float64               `json:"ops_per_second"`
	USecPerOp          *float64              `json:"usec_per_op_cpu_total"`
	AttemptsPerSecond  float64               `json:"attempts_per_second"`
	CompletedPerSecond float64               `json:"completed_per_second"`
	CPUDenominator     string                `json:"cpu_denominator"`
	// MaxRSSKBBefore/After (Task 12 follow-up, closing a documented gap in
	// F3's own metric list): getrusage(RUSAGE_SELF).Maxrss is a
	// HIGH-WATER-MARK, not an instantaneous reading, so "before" is not
	// actually meaningful on its own (it reflects everything since process
	// start, same as "after" minus growth during this specific loop) --
	// both are reported anyway, plus the delta, so a reader can see the
	// growth attributable to running N operations, not just an opaque
	// final number. On Linux, Getrusage's Maxrss is already in KB (unlike
	// macOS/BSD, where it is bytes -- this binary only ever runs in the
	// campaign's Linux containers, so no platform branch is needed).
	MaxRSSKBBefore int64 `json:"max_rss_kb_before"`
	MaxRSSKBAfter  int64 `json:"max_rss_kb_after"`
	MaxRSSKBDelta  int64 `json:"max_rss_kb_delta"`
}

func maxRSSKB() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return -1
	}
	return ru.Maxrss
}

func runWorker(op string, n int, workerIdx int, measureCPU bool) result {
	var cpu0, cpu1 cpuUsage
	var cpuErr error
	if measureCPU {
		cpu0, cpuErr = readCPUUsage()
	}
	rssBefore := maxRSSKB()
	t0 := time.Now()

	errs := 0
	counts := make(map[string]classCount)
	for i := 0; i < n; i++ {
		actualOp := op
		if op == "mixed" {
			actualOp = mixedCycle[i%len(mixedCycle)]
		}
		c := counts[actualOp]
		c.Attempted++
		if err := runOnce(actualOp); err != nil {
			errs++
			c.Errors++
		} else {
			c.Succeeded++
		}
		counts[actualOp] = c
	}

	wall := time.Since(t0).Seconds()
	if measureCPU && cpuErr == nil {
		cpu1, cpuErr = readCPUUsage()
	}
	rssAfter := maxRSSKB()
	r := result{
		ClassCounts: counts, NetworkTarget: networkTarget,
		Op: op, N: n, Worker: workerIdx, NCompleted: n - errs, NErrors: errs,
		WallSeconds:    wall,
		MaxRSSKBBefore: rssBefore,
		MaxRSSKBAfter:  rssAfter,
		MaxRSSKBDelta:  rssAfter - rssBefore,
	}
	if wall > 0 {
		r.OpsPerSecond = float64(n) / wall
		r.AttemptsPerSecond = float64(n) / wall
		r.CompletedPerSecond = float64(n-errs) / wall
	}
	if measureCPU && cpuErr == nil {
		cpuUser := cpu1.user - cpu0.user
		cpuSys := cpu1.system - cpu0.system
		cpuTotal := cpuUser + cpuSys
		r.CPUUserSeconds, r.CPUSysSeconds, r.CPUTotalSeconds = &cpuUser, &cpuSys, &cpuTotal
		r.CPUDenominator = "attempted operations; process self + waited children"
		if n > 0 {
			perOp := (cpuTotal * 1e6) / float64(n)
			r.USecPerOp = &perOp
		}
	} else if cpuErr != nil {
		r.CPUDenominator = "unavailable: " + cpuErr.Error()
	} else {
		// RUSAGE_SELF/CHILDREN are process-wide. Per-goroutine CPU is
		// unavailable, not zero; measure one window around the whole group.
		r.CPUDenominator = "unavailable per goroutine; see process-wide aggregate"
	}
	return r
}

func main() {
	op := flag.String("op", "exec", "exec|file|network|mixed")
	flag.StringVar(&networkTarget, "network-target", networkTarget, "live TCP listener host:port for successful permitted connects")
	flag.StringVar(&fileTarget, "file-target", fileTarget, "file read target")
	flag.StringVar(&execTarget, "exec-target", execTarget, "external executable")
	cycle := flag.String("mixed-cycle", "exec,file,network", "deterministic mixed operation cycle; repeated entries set proportions")
	n := flag.Int("n", 2000, "iteration count per worker")
	concurrency := flag.Int("concurrency", 1, "number of concurrent worker goroutines (F4 rate curve; each spawns its own subprocess for exec, so this drives genuine achieved concurrency, not sleep-throttling)")
	pacedDuration := flag.Duration("duration", 0, "positive measurement duration enables paced JSONL output")
	stabilization := flag.Duration("stabilization", 0, "paced workload stabilization duration")
	offeredRate := flag.Float64("offered-ops-per-second", 0, "target offered operations per second for this Pod")
	batchRepeats := flag.Int("batch-repeats", 1, "number of copies of the operation cycle in a paced batch")
	runID := flag.String("run-id", "", "campaign run identity for paced measurements")
	role := flag.String("role", "", "signed-policy workload role for paced measurements")
	startNS := flag.Int64("start-monotonic-ns", 0, "common CLOCK_MONOTONIC start on this worker")
	clock := flag.Bool("print-monotonic-ns", false, "print this worker's CLOCK_MONOTONIC in nanoseconds and exit")
	observeEffects := flag.Bool("observe-effects", false, "emit direct operation results and listener join keys in validation")
	flag.Parse()
	if *clock {
		now, err := workerClock()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(now)
		return
	}
	validOp := func(s string) bool { return s == "exec" || s == "file" || s == "network" }
	mixedCycle = strings.Split(*cycle, ",")
	for _, entry := range mixedCycle {
		if !validOp(entry) {
			fmt.Fprintln(os.Stderr, "invalid mixed-cycle entry:", entry)
			os.Exit(2)
		}
	}
	if !validOp(*op) && *op != "mixed" {
		fmt.Fprintln(os.Stderr, "invalid op:", *op)
		os.Exit(2)
	}
	if *n <= 0 || *concurrency <= 0 {
		fmt.Fprintln(os.Stderr, "n and concurrency must be positive")
		os.Exit(2)
	}

	if *pacedDuration != 0 || *stabilization != 0 || *offeredRate != 0 || *runID != "" || *role != "" || *batchRepeats != 1 || *startNS != 0 || *observeEffects {
		if *concurrency != 1 {
			fmt.Fprintln(os.Stderr, "paced mode runs one worker per Pod")
			os.Exit(2)
		}
		profile := []string{*op}
		if *op == "mixed" {
			profile = mixedCycle
		}
		if *batchRepeats < 1 || *batchRepeats > 10_000/len(profile) {
			fmt.Fprintln(os.Stderr, "each paced batch must contain between 1 and 10000 operations")
			os.Exit(2)
		}
		batch := make([]string, 0, len(profile)*(*batchRepeats))
		for i := 0; i < *batchRepeats; i++ {
			batch = append(batch, profile...)
		}
		if err := pacedWork(os.Stdout, pacedConfig{
			runID: *runID, role: *role, cycle: batch, offeredOps: *offeredRate,
			warmup: *stabilization, width: *pacedDuration,
			startNS: *startNS, observeEffects: *observeEffects,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *concurrency <= 1 {
		out := runWorker(*op, *n, 0, true)
		json.NewEncoder(os.Stdout).Encode(out)
		return
	}

	results := make([]result, *concurrency)
	var wg sync.WaitGroup
	cpu0, err := readCPUUsage()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	t0 := time.Now()
	for w := 0; w < *concurrency; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = runWorker(*op, *n, idx, false)
		}(w)
	}
	wg.Wait()
	wallTotal := time.Since(t0).Seconds()
	cpu1, err := readCPUUsage()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	agg := struct {
		Op                 string   `json:"op"`
		N                  int      `json:"n"`
		Concurrency        int      `json:"concurrency"`
		TotalOps           int      `json:"total_ops"`
		TotalErrors        int      `json:"total_errors"`
		WallSeconds        float64  `json:"wall_seconds"`
		CPUTotalSeconds    float64  `json:"cpu_total_seconds"`
		CPUUserSeconds     float64  `json:"cpu_user_seconds"`
		CPUSysSeconds      float64  `json:"cpu_sys_seconds"`
		CPUDenominator     string   `json:"cpu_denominator"`
		TotalAttempts      int      `json:"total_attempts"`
		AttemptsPerSecond  float64  `json:"attempts_per_second"`
		CompletedPerSecond float64  `json:"completed_per_second"`
		USecPerAttempt     float64  `json:"usec_per_attempt_cpu_total"`
		AggOpsPerSecond    float64  `json:"agg_ops_per_second"`
		Workers            []result `json:"workers"`
	}{Op: *op, N: *n, Concurrency: *concurrency, WallSeconds: wallTotal}

	for _, r := range results {
		agg.TotalOps += r.NCompleted
		agg.TotalErrors += r.NErrors
		agg.Workers = append(agg.Workers, r)
	}
	agg.CPUUserSeconds = cpu1.user - cpu0.user
	agg.CPUSysSeconds = cpu1.system - cpu0.system
	agg.CPUTotalSeconds = agg.CPUUserSeconds + agg.CPUSysSeconds
	agg.TotalAttempts = *n * *concurrency
	agg.CPUDenominator = "attempted operations; one process-wide window, self + waited children"
	agg.USecPerAttempt = agg.CPUTotalSeconds * 1e6 / float64(agg.TotalAttempts)
	if wallTotal > 0 {
		agg.AggOpsPerSecond = float64(agg.TotalOps) / wallTotal
		agg.CompletedPerSecond = agg.AggOpsPerSecond
		agg.AttemptsPerSecond = float64(agg.TotalAttempts) / wallTotal
	}
	json.NewEncoder(os.Stdout).Encode(agg)
}
