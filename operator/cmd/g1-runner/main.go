// Command g1-runner is the pod's own entrypoint process for Task 10's G1
// safe deny/allow tests. It must run INSIDE the same process the
// container starts with (not be invoked later via `kubectl exec`):
// empirically, once a cgroup's RuntimeSecurityPolicy is enforce-mode with
// a restrictive default-deny policy, `kubectl exec`'s own OCI runtime
// attach path (which itself needs to open several /proc files inside the
// container's namespaces to set up the new attached process) gets denied
// by the very same file_open LSM hook this experiment is testing --
// confirmed directly ("open /proc/sys/kernel/cap_last_cap: operation not
// permitted" from `kubectl exec`, not from this program). The container's
// OWN original process is unaffected (already running before the policy
// tightens), so this binary IS that original process, looping through all
// G1 conditions internally and printing one final JSON line at the end --
// same single-line-JSON-on-stdout convention as scale-generator/
// perf-workload, so the harness's already-hardened last-line capture
// logic works unchanged.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

type probeResult struct {
	Op                      string    `json:"op"`
	Condition               string    `json:"condition"` // "allow" or "deny"
	Rep                     int       `json:"rep"`
	Target                  string    `json:"target"`
	Success                 bool      `json:"success"`
	Errno                   string    `json:"errno,omitempty"`
	ErrnoIsEPERM            bool      `json:"errno_is_eperm"`
	SideEffectObserved      *bool     `json:"side_effect_observed"`
	EffectObservationSource string    `json:"effect_observation_source"`
	ExecutionStarted        *bool     `json:"execution_started,omitempty"`
	ExitCode                *int      `json:"exit_code,omitempty"`
	RawError                string    `json:"raw_error,omitempty"`
	ObservationID           string    `json:"observation_id,omitempty"`
	ObservationWriteError   string    `json:"observation_write_error,omitempty"`
	StartedUTC              time.Time `json:"started_utc"`
	FinishedUTC             time.Time `json:"finished_utc"`
	ElapsedNS               int64     `json:"elapsed_ns"`
}

var observationIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)

func errnoOf(err error) (syscall.Errno, bool) {
	for err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return errno, true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return 0, false
		}
		err = u.Unwrap()
	}
	return 0, false
}

func probeExecDetails(target string) (bool, string, bool, *int, string) {
	cmd := exec.Command(target)
	// Explicitly inherit this process's own already-open stdio FDs
	// rather than leaving Stdin/Stdout/Stderr nil: Go's os/exec opens
	// /dev/null for any nil stream, and that open() is itself subject to
	// the same file_open LSM hook this experiment tests -- under a
	// restrictive deny-by-default device policy (empirically discovered
	// running this exact test), the /dev/null open was denied and masked
	// whether the REQUESTED target's own execve() was allowed/denied.
	// Inheriting already-open FDs via fork requires no new open() call.
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		code := 0
		return true, "", false, &code, ""
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// A nonzero child exit is not an execve denial: the executable
		// started. Keep its exit status separate from the syscall result.
		code := exit.ExitCode()
		return true, "", false, &code, err.Error()
	}
	errno, ok := errnoOf(err)
	if !ok {
		return false, "", false, nil, err.Error()
	}
	return false, errno.Error(), errno == syscall.EPERM, nil, err.Error()
}

func probeFileOpen(target string) (bool, string, bool, string) {
	f, err := os.Open(target)
	if err != nil {
		errno, ok := errnoOf(err)
		if !ok {
			return false, "", false, err.Error()
		}
		return false, errno.Error(), errno == syscall.EPERM, err.Error()
	}
	defer f.Close()
	return true, "", false, ""
}

func connectAndMark(target, marker string) (bool, string, bool, string, string) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return false, "", false, "socket: " + err.Error(), ""
	}
	defer syscall.Close(fd)

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return false, "", false, "parse target: " + err.Error(), ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false, "", false, "parse port: " + err.Error(), ""
	}
	parsedIP := net.ParseIP(host).To4()
	if parsedIP == nil {
		return false, "", false, "parse ip: not IPv4: " + host, ""
	}
	var ip [4]byte
	copy(ip[:], parsedIP)

	err = syscall.Connect(fd, &syscall.SockaddrInet4{Port: port, Addr: ip})
	if err == nil {
		if marker != "" {
			// The connect result remains distinct from writing the marker.
			// Only the listening process can confirm receipt.
			timeout := syscall.Timeval{Sec: 2}
			if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &timeout); err != nil {
				return true, "", false, "", err.Error()
			}
			payload := []byte(marker + "\n")
			written, err := syscall.Write(fd, payload)
			if err != nil {
				return true, "", false, "", err.Error()
			}
			if written != len(payload) {
				return true, "", false, "", "short marker write"
			}
		}
		return true, "", false, "", ""
	}
	if errno, ok := err.(syscall.Errno); ok {
		return false, errno.Error(), errno == syscall.EPERM, err.Error(), ""
	}
	return false, "", false, err.Error(), ""
}

func run(op, condition, target string, rep int) probeResult {
	return runWithObserver(op, condition, target, rep, "")
}

func runWithObserver(op, condition, target string, rep int, observationID string) probeResult {
	startedAt := time.Now()
	var success, isEPERM bool
	var errno, rawErr string
	var exitCode *int
	var started *bool
	var markerError string
	switch op {
	case "exec":
		success, errno, isEPERM, exitCode, rawErr = probeExecDetails(target)
		value := success
		started = &value
	case "file":
		success, errno, isEPERM, rawErr = probeFileOpen(target)
	case "network":
		success, errno, isEPERM, rawErr, markerError = connectAndMark(target, observationID)
	}
	finishedAt := time.Now()
	// Local success is not an independent observation of the protected
	// effect. Roadmap V2 §5.6 requires the external oracle to supply it.
	// Unknown is null, never false or an inferred success value.
	return probeResult{
		Op: op, Condition: condition, Rep: rep, Target: target,
		Success: success, Errno: errno, ErrnoIsEPERM: isEPERM,
		SideEffectObserved: nil, EffectObservationSource: "not independently observed by g1-runner; external oracle required",
		ExecutionStarted: started, ExitCode: exitCode, RawError: rawErr,
		ObservationID: observationID, ObservationWriteError: markerError,
		StartedUTC: startedAt.UTC(), FinishedUTC: finishedAt.UTC(), ElapsedNS: finishedAt.Sub(startedAt).Nanoseconds(),
	}
}

func main() {
	bootstrapWait := flag.Duration("bootstrap-wait", 25*time.Second, "wait before starting tests, giving the harness time to mint the decision and patch the policy to enforce mode")
	preparedFixtures := flag.Bool("prepared-fixtures", false, "use preexisting benign fixtures without warming up execution or creating a file")
	startUTC := flag.Int64("start-unix-ns", 0, "optional common start time on the shared worker clock")
	pairInterval := flag.Duration("pair-interval", 0, "interval after executing the two direct targets for each class")
	execAllow := flag.String("exec-allow-target", "/bin/true", "")
	execDeny := flag.String("exec-deny-target", "/bin/false", "")
	fileAllow := flag.String("file-allow-target", "/tmp/allowed-testfile", "")
	fileDeny := flag.String("file-deny-target", "/etc/hostname", "")
	netAllow := flag.String("network-allow-target", "127.0.0.1:9999", "")
	netDeny := flag.String("network-deny-target", "127.0.0.1:8888", "")
	repsExec := flag.Int("reps-exec", 30, "")
	repsFile := flag.Int("reps-file", 15, "")
	repsNetwork := flag.Int("reps-network", 15, "")
	observationRun := flag.String("observation-run-id", "", "label for joining direct TCP connects to independent listener markers")
	flag.Parse()
	if *observationRun != "" && !observationIDPattern.MatchString(*observationRun) {
		fmt.Fprintln(os.Stderr, "observation-run-id must be 1–96 letters, digits, dots, underscores or hyphens")
		os.Exit(2)
	}
	if *pairInterval < 0 || *startUTC < 0 || (*startUTC > 0 && !*preparedFixtures) {
		fmt.Fprintln(os.Stderr, "a shared start requires prepared fixtures and the pair interval must be nonnegative")
		os.Exit(2)
	}

	time.Sleep(*bootstrapWait)
	if *preparedFixtures {
		if *startUTC > 0 {
			untilStart := time.Until(time.Unix(0, *startUTC))
			if untilStart <= 0 {
				fmt.Fprintln(os.Stderr, "the process missed its requested start time")
				os.Exit(2)
			}
			time.Sleep(untilStart)
		}
	} else {
		prepareLegacyFixtures(*execAllow, *fileAllow)
	}

	var results []probeResult
	for i := 1; i <= *repsExec; i++ {
		results = append(results, run("exec", "allow", *execAllow, i))
		results = append(results, run("exec", "deny", *execDeny, i))
		time.Sleep(*pairInterval)
	}
	for i := 1; i <= *repsFile; i++ {
		results = append(results, run("file", "allow", *fileAllow, i))
		results = append(results, run("file", "deny", *fileDeny, i))
		time.Sleep(*pairInterval)
	}
	for i := 1; i <= *repsNetwork; i++ {
		for _, condition := range []struct{ label, target string }{{"allow", *netAllow}, {"deny", *netDeny}} {
			marker := ""
			if *observationRun != "" {
				marker = fmt.Sprintf("%s-%s-%d", *observationRun, condition.label, i)
			}
			results = append(results, runWithObserver("network", condition.label, condition.target, i, marker))
		}
		time.Sleep(*pairInterval)
	}

	json.NewEncoder(os.Stdout).Encode(results)
}

func prepareLegacyFixtures(execAllow, fileAllow string) {
	// Diagnostic warm-up: repeatedly probe the exec-allow target (logged
	// to stderr, not part of the final JSON result) until it succeeds or
	// a hard cap is reached, instead of trusting a single fixed
	// bootstrap-wait. Two prior runs at 25s and 60s bootstrap-wait showed
	// inconsistent results (25s: allow succeeded; 60s: allow denied) even
	// though the RuntimeSecurityPolicy object's spec was confirmed
	// unchanged and correct throughout -- pointing at eBPF map
	// propagation/consistency timing this warm-up makes directly
	// observable instead of guessed at.
	warmupDeadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(warmupDeadline) {
		ok, errno, isEPERM, _, rawErr := probeExecDetails(execAllow)
		fmt.Fprintf(os.Stderr, "warmup exec-allow probe: success=%v errno=%q eperm=%v raw=%q\n", ok, errno, isEPERM, rawErr)
		if ok {
			break
		}
		time.Sleep(3 * time.Second)
	}

	// The file-allow target must be created by THIS process (the one the
	// container started with), matching AllowedPathPrefixes -- see
	// package comment for why kubectl exec cannot be used for this.
	if f, err := os.Create(fileAllow); err == nil {
		f.WriteString("g1 allow marker\n")
		f.Close()
	} else {
		fmt.Fprintf(os.Stderr, "warning: could not create file-allow target %s: %v\n", fileAllow, err)
	}
}
