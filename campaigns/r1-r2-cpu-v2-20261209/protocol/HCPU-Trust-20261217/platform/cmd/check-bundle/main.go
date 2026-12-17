// Command check-bundle has no online fetching or key-release path.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	platform "runtimeguard.local/hcpu-platform"
)

func read(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, (1<<20)+1))
}
func main() {
	pins := flag.String("pins", "", "private verifier-issued expected context")
	digest := flag.String("pins-sha256", "", "independently authenticated verifier file digest")
	bundle := flag.String("bundle", "", "private proof bundle")
	flag.Parse()
	if *pins == "" || *bundle == "" || *digest == "" {
		flag.Usage()
		os.Exit(2)
	}
	p, err := read(*pins)
	if err == nil {
		var b []byte
		b, err = read(*bundle)
		if err == nil {
			err = platform.CheckFiles(p, *digest, b, time.Now().UTC())
		}
	}
	out := map[string]any{"signatures_consistent": err == nil, "hardware_verified": false, "may_release": false}
	if err != nil {
		fmt.Fprintln(os.Stderr, "offline check failed:", err)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		os.Exit(2)
	}
	if err != nil {
		os.Exit(1)
	}
}
