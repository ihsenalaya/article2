// Package policy translates a RuntimeSecurityPolicy (article 2's own CRD,
// aiopsv1alpha1 — shared with the Operator, see go.mod's replace directive)
// into the set of BPF map entries needed to enforce/audit it for one
// cgroup. Building this translation is pure computation with no kernel I/O,
// so it is fully unit-testable; actually writing the result into the kernel
// maps is the loader's job (internal/loader), which does need real kernel
// privileges this dev machine's unprivileged user does not have — the split
// exists precisely so the part that *can* be tested here, is.
package policy

import (
	"fmt"
	"net/netip"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/pathhash"
)

// CgroupConfig mirrors bpf/common.h's struct cgroup_config.
type CgroupConfig struct {
	EnforcementMode    uint8 // lsmdetect/common.h HOOK_MODE_AUDIT (0) or HOOK_MODE_ENFORCE (1)
	ExecDefaultAllow   bool
	FileDefaultAllow   bool
	NetDefaultAllow    bool
	DeviceDefaultAllow bool
}

// PathRule is one exec_rules/file_rules entry: an exact path hash and its
// allow/deny action, for a specific cgroup (the cgroup ID is carried
// alongside in Plan, not duplicated per rule, since a Plan is always for one
// cgroup at a time).
type PathRule struct {
	Path     string // kept for logging/debugging; PathHash is what actually gets written
	PathHash uint64
	Allow    bool
}

// NetRule is a network prefix in wire byte order. A zero port means any
// port. DestAddrV4 retains the raw little-endian IPv4 representation.
type NetRule struct {
	CIDR       string
	DestAddrV4 uint32
	DestAddrV6 [16]byte
	IPv6       bool
	PrefixBits uint8
	DestPort   uint16
	Allow      bool
}

// Plan is the full, pure translation of a RuntimeSecurityPolicy for one
// cgroup.
type Plan struct {
	PolicyUID  string
	LeafPath   string // CPU only, resolved by the node agent
	Generation int64
	CgroupID   uint64
	Config     CgroupConfig
	ExecRules  []PathRule
	FileRules  []PathRule // covers plain files and /dev/* device paths — see agent.bpf.c doc comment
	NetRules   []NetRule
}

// SkippedCIDR is diagnostic information. Enforcement rejects a partial plan.
type SkippedCIDR struct {
	Policy string // "allowedCIDRs" or "deniedCIDRs", for error context
	CIDR   string
	Reason string
}

// BuildPlan translates policy for cgroupID into a Plan. enforcementMode
// should come from lsmdetect.DetermineMode (0=audit, 1=enforce) — it is a
// node-wide fact, not something the policy itself decides, since a node
// without active BPF-LSM cannot enforce regardless of what the policy asks
// for (see cgroup_config's doc comment in agent.bpf.c and DESIGN.md).
func BuildPlan(cgroupID uint64, p *aiopsv1alpha1.RuntimeSecurityPolicy, enforcementMode uint8) (*Plan, []SkippedCIDR, error) {
	if p != nil && isBoundGPU(p) {
		return nil, nil, fmt.Errorf("NVIDIA profile requires independently verified assignment for this leaf")
	}
	return buildPlan(cgroupID, p, enforcementMode)
}

func buildPlan(cgroupID uint64, p *aiopsv1alpha1.RuntimeSecurityPolicy, enforcementMode uint8) (*Plan, []SkippedCIDR, error) {
	if p == nil {
		return nil, nil, fmt.Errorf("policy must not be nil")
	}

	plan := &Plan{
		PolicyUID:  string(p.UID),
		CgroupID:   cgroupID,
		Generation: p.Generation,
		Config: CgroupConfig{
			EnforcementMode:    enforcementMode,
			ExecDefaultAllow:   p.Spec.Exec.DefaultAction == "allow",
			FileDefaultAllow:   p.Spec.FileAccess.DefaultAction == "allow",
			NetDefaultAllow:    p.Spec.NetworkEgress.DefaultAction == "allow",
			DeviceDefaultAllow: p.Spec.DeviceAccess.DefaultAction == "allow",
		},
	}

	for _, path := range p.Spec.Exec.AllowedPaths {
		plan.ExecRules = append(plan.ExecRules, pathRule(path, true))
	}
	for _, path := range p.Spec.Exec.DeniedPaths {
		plan.ExecRules = append(plan.ExecRules, pathRule(path, false))
	}

	// Denied entries follow allowed entries, so the loader writes deny
	// entries to the map last and they win on
	// duplicate keys (a path both allowed and denied is a policy authoring
	// error, but "deny wins" is the safer of the two silent resolutions).
	// For file/device rules, apply the same allow-then-deny ordering,
	// combining FileAccessPolicy and DeviceAccessPolicy into the single
	// file_rules map agent.bpf.c's file_open/openat hooks both consult.
	for _, path := range p.Spec.FileAccess.AllowedPathPrefixes {
		plan.FileRules = append(plan.FileRules, pathRule(path, true))
	}
	for _, path := range p.Spec.DeviceAccess.AllowedDevicePaths {
		plan.FileRules = append(plan.FileRules, pathRule(path, true))
	}
	for _, path := range p.Spec.FileAccess.DeniedPathPrefixes {
		plan.FileRules = append(plan.FileRules, pathRule(path, false))
	}

	var skipped []SkippedCIDR
	add := func(name string, cidrs []string, ports []int32, allow bool) {
		for _, cidr := range cidrs {
			rules, err := netRulesForCIDR(cidr, ports, allow)
			if err != nil {
				skipped = append(skipped, SkippedCIDR{Policy: name, CIDR: cidr, Reason: err.Error()})
				continue
			}
			plan.NetRules = append(plan.NetRules, rules...)
		}
	}
	for _, port := range p.Spec.NetworkEgress.AllowedPorts {
		if port < 1 || port > 65535 {
			return nil, nil, fmt.Errorf("invalid destination port %d", port)
		}
	}
	add("allowedCIDRs", p.Spec.NetworkEgress.AllowedCIDRs, p.Spec.NetworkEgress.AllowedPorts, true)
	add("deniedCIDRs", p.Spec.NetworkEgress.DeniedCIDRs, nil, false)
	if len(skipped) > 0 && enforcementMode != 0 {
		return nil, skipped, fmt.Errorf("invalid %s entry %q: %s", skipped[0].Policy, skipped[0].CIDR, skipped[0].Reason)
	}
	return plan, skipped, nil
}

func pathRule(path string, allow bool) PathRule {
	return PathRule{Path: path, PathHash: pathhash.Hash(path), Allow: allow}
}

func netRulesForCIDR(cidr string, ports []int32, allow bool) ([]NetRule, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		ip, e := netip.ParseAddr(cidr)
		if e != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid IP address or prefix %q", cidr)
		}
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return nil, fmt.Errorf("ambiguous mapped IPv4 prefix %q", cidr)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	ip := prefix.Masked().Addr()
	r := NetRule{CIDR: cidr, IPv6: ip.Is6(), PrefixBits: uint8(prefix.Bits()), Allow: allow}
	if r.IPv6 {
		r.DestAddrV6 = ip.As16()
	} else {
		v := ip.As4()
		r.DestAddrV4 = uint32(v[3])<<24 | uint32(v[2])<<16 | uint32(v[1])<<8 | uint32(v[0])
	}
	if len(ports) == 0 {
		return []NetRule{r}, nil
	}
	out := make([]NetRule, 0, len(ports))
	for _, port := range ports {
		r.DestPort = uint16(port)
		out = append(out, r)
	}
	return out, nil
}
