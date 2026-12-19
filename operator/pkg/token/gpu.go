package token

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

// GPUAccessRequest is the single-GPU NVIDIA profile. A missing request retains
// the legacy wire format. An explicit empty list grants no NVIDIA device.
type GPUAccessRequest struct {
	AssignmentSHA256   string   `json:"assignment_sha256"`
	AllowedDevicePaths []string `json:"allowed_device_paths"`
}

const GPUProfile = "runtime-guard-policy-derivation/nvidia-v1"

var (
	assignmentDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
	gpuUUID          = regexp.MustCompile(`^GPU-[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
	gpuPath          = regexp.MustCompile(`^/dev/nvidia(0|ctl|-uvm|-uvm-tools|-modeset|-caps/nvidia-cap[0-9]+)$`)
	imageRef         = regexp.MustCompile(`^[^@[:space:]]+@sha256:[a-f0-9]{64}$`)
)

// ValidateGPU checks signed intent only. Allocation and hardware provenance
// need a separate, authenticated measurement from the assigned node.
func (p Payload) ValidateGPU() error {
	if err := p.validateOwner(); err != nil {
		return err
	}
	g := p.GPUAccessRequest
	if g == nil {
		return nil
	}
	if p.RuntimeClass != "nvidia" || !gpuUUID.MatchString(p.GPUIdentity) ||
		!assignmentDigest.MatchString(g.AssignmentSHA256) || !assignmentDigest.MatchString(p.ModelDigest) ||
		!assignmentDigest.MatchString(p.PodSpecHash) || !imageRef.MatchString(p.ImageDigest) ||
		strings.TrimSpace(p.PodUID) == "" || strings.TrimSpace(p.NodeIdentity) == "" {
		return fmt.Errorf("incomplete NVIDIA identity, image, model or allocation")
	}
	// The historical hash canonicalizer uses binary64 numbers.
	if p.DecisionEpoch > (1<<53)-1 || p.DecisionVersion > (1<<53)-1 {
		return fmt.Errorf("NVIDIA version outside canonical integer range")
	}
	x, f, n := p.ExecPolicyRequest, p.FilePolicyRequest, p.NetworkPolicyRequest
	if x == nil || x.EnforcementMode != "enforce" || x.DefaultAction != "deny" ||
		f == nil || f.DefaultAction != "deny" || n == nil || n.DefaultAction != "deny" {
		return fmt.Errorf("NVIDIA requires explicit enforcement and default deny")
	}
	if g.AllowedDevicePaths == nil {
		return fmt.Errorf("NVIDIA device list must be explicit")
	}
	seen := map[string]bool{}
	for _, name := range g.AllowedDevicePaths {
		if !gpuPath.MatchString(name) || len(name) > 255 || seen[name] {
			return fmt.Errorf("invalid or duplicate NVIDIA device")
		}
		seen[name] = true
	}
	for _, group := range [][]string{f.AllowedPaths, f.DeniedPaths, x.AllowedPaths, x.DeniedPaths} {
		for _, name := range group {
			if !path.IsAbs(name) || name != path.Clean(name) || len(name) > 255 || strings.ContainsAny(name, "\x00*?[]") ||
				strings.HasPrefix(name, "/dev/nvidia") {
				return fmt.Errorf("invalid path or NVIDIA path outside signed device list")
			}
		}
	}
	for _, cidrs := range [][]string{n.AllowedCIDRs, n.DeniedCIDRs} {
		for _, cidr := range cidrs {
			addr, err := netip.ParseAddr(strings.TrimSuffix(cidr, "/32"))
			if err != nil || !addr.Is4() {
				return fmt.Errorf("NVIDIA profile requires exact IPv4 hosts")
			}
		}
	}
	for _, port := range n.AllowedPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid allowed port")
		}
	}
	return nil
}
