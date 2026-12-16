package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalNodeKeys(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, dir := range []string{a, b} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	ka, err := keyInDirectory(a)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := keyInDirectory(b)
	if err != nil || bytes.Equal(ka, kb) {
		t.Fatal("keys not independent")
	}
	again, err := keyInDirectory(a)
	if err != nil || !bytes.Equal(ka, again) {
		t.Fatal("key changed")
	}
	if _, err = selectSigningKey(a, "00"); err == nil {
		t.Fatal("ambiguous sources")
	}
	seed := filepath.Join(a, "seed")
	if err = os.Chmod(seed, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = keyInDirectory(a); err == nil {
		t.Fatal("insecure seed accepted")
	}
	if err = os.Remove(seed); err != nil {
		t.Fatal(err)
	}
	if _, err = keyInDirectory(a); err == nil {
		t.Fatal("silently regenerated key")
	}
	if err = os.Symlink(filepath.Join(b, "seed"), seed); err != nil {
		t.Fatal(err)
	}
	if _, err = keyInDirectory(a); err == nil {
		t.Fatal("symlink accepted")
	}
}
