package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	platformcrypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
)

// The agent receives a dedicated host directory on the node. Never fall
// back to the environment if the local identity cannot be loaded.
func selectSigningKey(dir, supplied string) (ed25519.PrivateKey, error) {
	if dir == "" {
		return platformcrypto.PrivKeyFromHex(supplied)
	}
	if supplied != "" || os.Geteuid() != 0 || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("require root and only one key source")
	}
	return keyInDirectory(dir)
}

func keyInDirectory(dir string) (ed25519.PrivateKey, error) {
	secure := func(path string, directory bool) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 || info.IsDir() != directory || (!directory && (!info.Mode().IsRegular() || st.Nlink != 1)) {
			return fmt.Errorf("unsafe signing key location")
		}
		return nil
	}
	if err := secure(dir, true); err != nil {
		return nil, err
	}
	seedFile := filepath.Join(dir, "seed")
	publicFile := filepath.Join(dir, "public.hex")
	if _, err := os.Lstat(seedFile); os.IsNotExist(err) {
		if _, e := os.Lstat(publicFile); !os.IsNotExist(e) {
			return nil, fmt.Errorf("lost node seed")
		}
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		if e = createExclusive(seedFile, key.Seed()); e != nil {
			return nil, e
		}
	}
	if e := secure(seedFile, false); e != nil {
		return nil, e
	}
	seed, e := os.ReadFile(seedFile)
	if e != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("unreadable node seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	want := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if _, e := os.Lstat(publicFile); os.IsNotExist(e) {
		if e = createExclusive(publicFile, []byte(want)); e != nil {
			return nil, e
		}
	}
	if e := secure(publicFile, false); e != nil {
		return nil, e
	}
	pub, e := os.ReadFile(publicFile)
	if e != nil || string(pub) != want {
		return nil, fmt.Errorf("local node pin mismatch")
	}
	return key, nil
}
func createExclusive(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	return f.Sync()
}
