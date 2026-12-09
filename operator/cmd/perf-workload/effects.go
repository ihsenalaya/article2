package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// attemptObservation is opt-in. The short validation uses these extra
// records to check both the local result and the independent TCP accept.
type attemptObservation struct {
	Type       string `json:"type"`
	RunID      string `json:"run_id"`
	Role       string `json:"role"`
	Phase      string `json:"phase"`
	Batch      int    `json:"batch_index"`
	Operation  int    `json:"operation_index"`
	Class      string `json:"class"`
	Target     string `json:"target"`
	StartNS    int64  `json:"start_monotonic_ns"`
	EndNS      int64  `json:"end_monotonic_ns"`
	LocalTCP   string `json:"local_tcp,omitempty"`
	ReadDigest string `json:"read_sha256,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Errno      int    `json:"errno,omitempty"`
	Error      string `json:"error,omitempty"`
}

func recordAttempt(writer *json.Encoder, cfg pacedConfig, phase string, batch, index int, class string) (time.Time, error, error) {
	event := attemptObservation{Type: "attempt", RunID: cfg.runID, Role: cfg.role, Phase: phase,
		Batch: batch, Operation: index, Class: class}
	var err error
	event.StartNS, err = workerClock()
	if err != nil {
		return time.Time{}, nil, err
	}
	switch class {
	case "exec":
		event.Target = execTarget
		err = runOnce(class)
		var status *exec.ExitError
		if err == nil {
			code := 0
			event.ExitCode = &code
		} else if errors.As(err, &status) {
			code := status.ExitCode()
			event.ExitCode = &code
		}
	case "file":
		event.Target = fileTarget
		event.ReadDigest, err = readValidationFile(fileTarget)
	case "network":
		event.Target = networkTarget
		var connection net.Conn
		connection, err = net.DialTimeout("tcp", networkTarget, 500*time.Millisecond)
		if err == nil {
			event.LocalTCP = connection.LocalAddr().String()
			err = connection.Close()
		}
	}
	finished := time.Now()
	var clockErr error
	event.EndNS, clockErr = workerClock()
	if clockErr != nil {
		return finished, err, clockErr
	}
	if err != nil {
		event.Error = err.Error()
		var errno syscall.Errno
		if errors.As(err, &errno) {
			event.Errno = int(errno)
		}
	}
	return finished, err, writer.Encode(event)
}

func readValidationFile(target string) (string, error) {
	f, err := os.Open(target)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var buf [64]byte
	n, err := f.Read(buf[:])
	if err != nil && err != io.EOF {
		return "", err
	}
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:]), nil
}
