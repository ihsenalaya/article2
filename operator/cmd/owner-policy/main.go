// Command owner-policy verifies a D token and emits the same immutable
// RuntimeSecurityPolicy spec as the operator. It does not authorize launch.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"github.com/ihsenalaya/runtime-guard-operator/internal/controller"
	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"os"
)

func run() error {
	file := flag.String("decision", "", "JSON placement token assembled by gpu-decision")
	key := flag.String("public-key-hex", "", "independently pinned Ed25519 public key")
	agent := flag.String("agent-image", "", "agent image with digest")
	ns := flag.String("namespace", "", "placement decision and target namespace")
	name := flag.String("decision-name", "", "placement decision object name (defaults to decision_id)")
	pod := flag.String("pod", "", "target Pod name")
	flag.Parse()
	if *file == "" || flag.NArg() != 0 {
		return fmt.Errorf("specify a signed decision file and named options only")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	pub, err := platform.PubKeyFromHex(*key)
	if err != nil {
		return err
	}
	spec, err := controller.DeriveOwnerPolicy(string(raw), pub, *agent, *ns, *name, *pod)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(spec)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
