// Command gpu-decision is an offline adapter. It has no network operations,
// private-key input, API client, or deployment privileges.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	platform "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

func run() error {
	file := flag.String("payload", "", "private JSON payload file")
	action := flag.String("action", "", "input or assemble")
	signature := flag.String("signature-file", "", "private JSON file containing data.signature")
	public := flag.String("public-key-hex", "", "independent pinned Ed25519 public key")
	version := flag.Int("key-version", 0, "pinned Transit key version")
	requireOwner := flag.Bool("require-owner", false, "require signed OPA owner requirements")
	flag.Parse()
	if *file == "" || *version < 1 || flag.NArg() != 0 {
		return fmt.Errorf("private payload and positive key version required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	payload, input, err := token.GPUTransitInput(raw, time.Now())
	if err != nil {
		return err
	}
	if *requireOwner && payload.OwnerRequirements == nil {
		return fmt.Errorf("missing signed owner requirements")
	}
	switch *action {
	case "input":
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"input": input, "key_version": *version})
	case "assemble":
		pub, err := platform.PubKeyFromHex(*public)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(*signature)
		if err != nil {
			return err
		}
		var response struct{ Data struct{ Signature string } }
		if err = json.Unmarshal(raw, &response); err != nil {
			return err
		}
		tok, err := token.AssembleGPU(payload, response.Data.Signature, *version, pub)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(tok)
	default:
		return fmt.Errorf("specify input or assemble")
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
