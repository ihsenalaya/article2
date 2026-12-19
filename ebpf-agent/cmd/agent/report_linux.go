package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"os"
	"path/filepath"
	"regexp"
)

const reportRoot = "/var/lib/runtime-guard-agent/h100-reports"

var validUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var reportDigest = regexp.MustCompile("^[0-9a-f]{64}$")

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func safeDirectory(path string) error {
	err := os.Mkdir(path, 0700)
	if err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("unsafe evidence directory")
	}
	return syncDirectory(filepath.Dir(path))
}

// Write once. A crash or error can leave a staged-only record but cannot
// silently replace a signed sequence or acknowledge an uncertain publication.
func persist(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	done := f.Close()
	if err != nil {
		return err
	}
	if done != nil {
		return done
	}
	return syncDirectory(filepath.Dir(path))
}
func storeReport(root string, obj *api.RuntimePlacementEvidence, publish func() error) error {
	s := obj.Status
	n := s.EvidenceSequence
	if !validUID.MatchString(s.PodUID) || n <= 0 || s.MonitorEpoch == "" || !reportDigest.MatchString(s.Signature.PayloadDigest) || s.Signature.Signature == "" {
		return fmt.Errorf("incomplete signed report")
	}
	if err := safeDirectory(root); err != nil {
		return err
	}
	dir := filepath.Join(root, s.PodUID)
	if err := safeDirectory(dir); err != nil {
		return err
	}
	path := func(i int64) string { return filepath.Join(dir, fmt.Sprintf("%020d", i)) }
	if n == 1 {
		if s.PreviousEvidenceDigest != "" {
			return fmt.Errorf("unexpected predecessor")
		}
	} else {
		var prior api.RuntimePlacementEvidence
		buf, err := os.ReadFile(path(n-1) + ".published.json")
		if err != nil || json.Unmarshal(buf, &prior) != nil {
			return fmt.Errorf("missing predecessor")
		}
		p := prior.Status
		if p.EvidenceSequence != n-1 || p.PodUID != s.PodUID || p.MonitorEpoch != s.MonitorEpoch || p.Signature.PayloadDigest != s.PreviousEvidenceDigest || p.CgroupID != s.CgroupID || p.TrustBinding != s.TrustBinding || p.PolicyHash != s.PolicyHash || p.DecisionHash != s.DecisionHash {
			return fmt.Errorf("report chain changed")
		}
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	if err = persist(path(n)+".prepared.json", raw); err != nil {
		return err
	}
	if err = publish(); err != nil {
		return err
	}
	signed, err := json.Marshal(s)
	if err != nil {
		return err
	}
	actual, err := json.Marshal(obj.Status)
	if err != nil || !bytes.Equal(signed, actual) {
		return fmt.Errorf("signed status changed at publication")
	}
	raw, err = json.Marshal(obj)
	if err != nil {
		return err
	}
	return persist(path(n)+".published.json", raw)
}
