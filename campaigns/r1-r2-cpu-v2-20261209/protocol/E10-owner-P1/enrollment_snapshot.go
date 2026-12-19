// Command enrollment_snapshot rechecks an archived diagnostic at the recorded
// signature time. It cannot grant access, sign anything or fetch new evidence.
package main

import (
	"encoding/json"
	"io"
	"os"
	"time"

	platform "runtimeguard.local/hcpu-platform"
)

type snapshot struct {
	Verifier  []byte
	Digest    string
	Bundle    []byte
	Timestamp int64
}

func main() {
	var s snapshot
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF || s.Timestamp <= 0 ||
		platform.CheckFiles(s.Verifier, s.Digest, s.Bundle, time.Unix(s.Timestamp, 0).UTC()) != nil {
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(map[string]bool{
		"signatures_consistent": true, "hardware_verified": false, "may_release": false,
	}) != nil {
		os.Exit(2)
	}
}
