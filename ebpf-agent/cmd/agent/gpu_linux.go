package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/gpugate"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	core "k8s.io/api/core/v1"
)

type gpuSource struct {
	path, session, tpm, root string
	key                      ed25519.PublicKey
}

func newGPUSource(path, session, key, tpm, root, anchor string, mode lsmdetect.Mode, trust, benchmark bool, poll time.Duration) (*gpuSource, error) {
	if path == "" && key == "" && session == "" {
		return nil, nil
	}
	pub, err := hex.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || session == "" || !filepath.IsAbs(path) || !filepath.IsAbs(root) || !filepath.IsAbs(tpm) || !trust || benchmark || mode != lsmdetect.ModeEnforce || poll <= 0 || poll >= 15*time.Second {
		return nil, errors.New("invalid GPU trust configuration")
	}
	// The D key must already be pinned on this host. Do not enroll on first use.
	pin, err := os.ReadFile(anchor)
	if err != nil || strings.TrimSpace(string(pin)) == "" || strings.EqualFold(strings.TrimSpace(string(pin)), key) {
		return nil, errors.New("require a separate preprovisioned D anchor")
	}
	return &gpuSource{path, session, tpm, root, pub}, nil
}

func (g *gpuSource) apply(writer policyWriter, p *api.RuntimeSecurityPolicy, r trustverify.Result, pod *core.Pod, ids []uint64, prev trackedPod, decisionKey ed25519.PublicKey, expiry *time.Time) (uint64, error) {
	m, ok := writer.(gpugate.Maps)
	if g == nil || !ok || len(decisionKey) != ed25519.PublicKeySize || g.key.Equal(decisionKey) || pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName != "nvidia" || len(pod.Spec.Containers) != 1 || len(pod.Spec.EphemeralContainers) > 0 {
		return 0, errors.New("GPU admission not configured or ambiguous")
	}
	ctr := pod.Spec.Containers[0]
	count := ctr.Resources.Limits["nvidia.com/gpu"]
	if count.String() != "1" || ctr.Image != p.Spec.Binding.ImageDigest || ctr.Name == "" {
		return 0, errors.New("GPU count, image or container mismatch")
	}
	f, err := os.OpenFile(g.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return 0, errors.New("unprotected allocation record")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil {
		return 0, err
	}
	x, err := gpugate.Parse(raw, g.key, time.Now())
	if err != nil {
		return 0, err
	}
	if prev.podUID == string(pod.UID) && !prev.authorizationUnknown && prev.revokedAt == nil && !slices.Equal(prev.cgroupIDs, []uint64{x.Leaf.Cgroup}) {
		return 0, errors.New("changed GPU leaf requires invalidation")
	}
	current := func() (gpugate.Local, error) {
		var zero gpugate.Local
		pin, e := readPin(g.tpm)
		if e != nil {
			return zero, e
		}
		boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if e != nil {
			return zero, e
		}
		for _, s := range pod.Status.ContainerStatuses {
			if s.Name == ctr.Name && s.ContainerID != "" && s.ContainerID != "containerd://"+x.Container {
				return zero, errors.New("container identity drift")
			}
		}
		paths, e := cgroupmap.FindLeafCgroupPaths(g.root, string(pod.UID))
		if e != nil {
			return zero, e
		}
		for _, path := range paths {
			base := filepath.Base(path)
			if base != "cri-containerd-"+x.Container+".scope" && base != x.Container {
				continue
			}
			leaf, err := cgroupmap.CgroupID(path)
			if err != nil {
				return zero, err
			}
			procs, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
			if err != nil || !slices.Contains(strings.Fields(string(procs)), strconv.FormatInt(x.PID, 10)) {
				return zero, errors.New("GPU process not on application leaf")
			}
			if pin.Node != pod.Spec.NodeName || pin.UID != string(pod.UID) {
				return zero, fmt.Errorf("TPM pin outside pod")
			}
			return gpugate.Local{Session: g.session, Boot: strings.TrimSpace(string(boot)), Container: x.Container, Name: ctr.Name, Binding: pin.Binding, Decision: pin.Decision, Policy: pin.Policy, Node: pin.Node, UID: pin.UID, Cgroup: pin.Cgroup, KeyName: pin.KeyName, PID: x.PID, Generation: pin.Generation, LeafID: leaf, Challenge: pin.Challenge, Recipient: pin.Recipient}, nil
		}
		return zero, errors.New("GPU application leaf unavailable")
	}
	if !slices.Contains(ids, x.Leaf.Cgroup) {
		return 0, errors.New("untracked GPU leaf")
	}
	if prev.gpuExpiry.IsZero() || prev.policyHash != r.PolicyHash || prev.policyGeneration != p.Generation || prev.revokedAt != nil || prev.authorizationUnknown || !time.Now().Before(prev.gpuExpiry) {
		if _, err = writer.RevokeCgroup(x.Leaf.Cgroup); err != nil {
			return 0, err
		}
	}
	id, err := gpugate.Apply(m, p, r, ids, raw, g.key, current)
	if err == nil {
		*expiry = x.Leaf.ExpiresAt
		if a := p.Status.Attestation; a != nil {
			*expiry = time.Unix(a.ValidUntil, 0).UTC()
		}
	}
	return id, err
}

// Expiry is independent of the Kubernetes list/watch path. Host failure and
// stalled map I/O still require an external watchdog and fresh admission checks.
func expireGPU(ctx context.Context, logger *slog.Logger, tracker *podTracker, writer policyWriter) {
	timer := time.NewTicker(200 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			tracker.mu.Lock()
			for key, info := range tracker.tracked {
				if info.gpuExpiry.IsZero() || time.Now().Before(info.gpuExpiry) || info.revokedAt != nil {
					continue
				}
				info.authorizationUnknown = true
				if invalidate(logger, writer, key, tracker.cleanupIDs(info, nil), "gpu-permit-expired") {
					info.gpuExpiry = time.Time{}
				}
				tracker.tracked[key] = info
			}
			tracker.mu.Unlock()
		}
	}
}
