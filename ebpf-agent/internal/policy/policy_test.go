package policy

import (
	"testing"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/pathhash"
)

func minimalPolicy() *aiopsv1alpha1.RuntimeSecurityPolicy {
	return &aiopsv1alpha1.RuntimeSecurityPolicy{
		Spec: aiopsv1alpha1.RuntimeSecurityPolicySpec{
			Exec:          aiopsv1alpha1.ExecPolicy{DefaultAction: "deny"},
			FileAccess:    aiopsv1alpha1.FileAccessPolicy{DefaultAction: "deny"},
			NetworkEgress: aiopsv1alpha1.NetworkEgressPolicy{DefaultAction: "deny"},
			DeviceAccess:  aiopsv1alpha1.DeviceAccessPolicy{DefaultAction: "deny"},
		},
	}
}

func TestBuildPlan_DefaultActionsTranslated(t *testing.T) {
	p := minimalPolicy()
	p.Spec.Exec.DefaultAction = "allow"
	p.Spec.NetworkEgress.DefaultAction = "allow"

	plan, skipped, err := BuildPlan(42, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped CIDRs, got %+v", skipped)
	}
	if !plan.Config.ExecDefaultAllow {
		t.Error("expected ExecDefaultAllow=true")
	}
	if plan.Config.FileDefaultAllow {
		t.Error("expected FileDefaultAllow=false")
	}
	if !plan.Config.NetDefaultAllow {
		t.Error("expected NetDefaultAllow=true")
	}
	if plan.CgroupID != 42 {
		t.Errorf("expected CgroupID=42, got %d", plan.CgroupID)
	}
}

func TestBuildPlan_RejectsNilPolicy(t *testing.T) {
	if _, _, err := BuildPlan(1, nil, 0); err == nil {
		t.Fatal("expected error for nil policy")
	}
}

func TestBuildPlan_ExecRulesUseCorrectHashesAndOrder(t *testing.T) {
	p := minimalPolicy()
	p.Spec.Exec.AllowedPaths = []string{"/bin/bash"}
	p.Spec.Exec.DeniedPaths = []string{"/usr/bin/curl"}

	plan, _, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.ExecRules) != 2 {
		t.Fatalf("expected 2 exec rules, got %d", len(plan.ExecRules))
	}
	// The loader writes in plan order: deny must follow allow so it wins
	// when a path occurs in both lists.
	if plan.ExecRules[0].Path != "/bin/bash" || !plan.ExecRules[0].Allow {
		t.Errorf("expected first rule to be allow /bin/bash, got %+v", plan.ExecRules[0])
	}
	if plan.ExecRules[1].Path != "/usr/bin/curl" || plan.ExecRules[1].Allow {
		t.Errorf("expected second rule to be deny /usr/bin/curl, got %+v", plan.ExecRules[1])
	}
	if plan.ExecRules[0].PathHash != pathhash.Hash("/bin/bash") {
		t.Error("expected PathHash to match pathhash.Hash exactly (cross-language contract)")
	}
}

func TestBuildPlan_FileRulesCombineFileAndDevicePolicies(t *testing.T) {
	p := minimalPolicy()
	p.Spec.FileAccess.AllowedPathPrefixes = []string{"/models/weights.bin"}
	p.Spec.DeviceAccess.AllowedDevicePaths = []string{"/dev/nvidia0"}
	p.Spec.FileAccess.DeniedPathPrefixes = []string{"/etc/shadow"}

	plan, _, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.FileRules) != 3 {
		t.Fatalf("expected 3 file rules (file+device+denied combined), got %d", len(plan.FileRules))
	}
	var sawDevice, sawFile, sawDenied bool
	for _, r := range plan.FileRules {
		switch r.Path {
		case "/dev/nvidia0":
			sawDevice = r.Allow
		case "/models/weights.bin":
			sawFile = r.Allow
		case "/etc/shadow":
			sawDenied = !r.Allow
		}
	}
	if !sawDevice || !sawFile || !sawDenied {
		t.Errorf("expected all three rules present with correct actions, got %+v", plan.FileRules)
	}
}

func TestBuildPlan_DeviceRulesUseFileHookMap(t *testing.T) {
	p := minimalPolicy()
	p.Spec.DeviceAccess.DefaultAction = "allow"
	p.Spec.DeviceAccess.AllowedDevicePaths = []string{"/dev/nvidia0"}

	plan, skipped, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped CIDRs, got %+v", skipped)
	}
	if !plan.Config.DeviceDefaultAllow {
		t.Error("expected DeviceDefaultAllow=true")
	}
	if len(plan.FileRules) != 1 {
		t.Fatalf("expected 1 device path rule in file_rules, got %d", len(plan.FileRules))
	}
	r := plan.FileRules[0]
	if r.Path != "/dev/nvidia0" || !r.Allow {
		t.Fatalf("expected allow rule for /dev/nvidia0 in file_rules, got %+v", r)
	}
	if r.PathHash != pathhash.Hash("/dev/nvidia0") {
		t.Error("expected device path hash to match pathhash.Hash exactly")
	}
}

func TestBuildPlan_NetCIDR_SingleHostNoPorts(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.AllowedCIDRs = []string{"10.0.0.1/32"}

	plan, skipped, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped CIDRs, got %+v", skipped)
	}
	if len(plan.NetRules) != 1 {
		t.Fatalf("expected 1 net rule, got %d", len(plan.NetRules))
	}
	r := plan.NetRules[0]
	if r.DestPort != 0 {
		t.Errorf("expected port wildcard (0) when AllowedPorts is empty, got %d", r.DestPort)
	}
	if !r.Allow {
		t.Error("expected allow=true")
	}
	// 10.0.0.1 raw s_addr, cross-verified against a compiled C reference
	// using inet_pton + struct sockaddr_in (see EXPERIMENTS_LOG.md Phase 4).
	const want = 0x0100000a
	if r.DestAddrV4 != want {
		t.Errorf("DestAddrV4 = 0x%08x, want 0x%08x (C-verified raw s_addr for 10.0.0.1)", r.DestAddrV4, want)
	}
}

func TestBuildPlan_NetCIDR_BareIPTreatedAsSlash32(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.AllowedCIDRs = []string{"1.2.3.4"}

	plan, skipped, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped CIDRs for a bare IP, got %+v", skipped)
	}
	if len(plan.NetRules) != 1 {
		t.Fatalf("expected 1 net rule, got %d", len(plan.NetRules))
	}
	// 1.2.3.4 raw s_addr, cross-verified against the same compiled C reference.
	const want = 0x04030201
	if plan.NetRules[0].DestAddrV4 != want {
		t.Errorf("DestAddrV4 = 0x%08x, want 0x%08x (C-verified raw s_addr for 1.2.3.4)", plan.NetRules[0].DestAddrV4, want)
	}
}

func TestBuildPlan_NetCIDR_WithExplicitPorts(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.AllowedCIDRs = []string{"10.0.0.1/32"}
	p.Spec.NetworkEgress.AllowedPorts = []int32{443, 8443}

	plan, _, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.NetRules) != 2 {
		t.Fatalf("expected 2 net rules (one per port), got %d", len(plan.NetRules))
	}
	ports := map[uint16]bool{}
	for _, r := range plan.NetRules {
		ports[r.DestPort] = true
	}
	if !ports[443] || !ports[8443] {
		t.Errorf("expected rules for ports 443 and 8443, got %+v", plan.NetRules)
	}
}

func TestBuildPlan_NetDeniedCIDRProducesDenyRule(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.DeniedCIDRs = []string{"10.0.0.9/32"}

	plan, skipped, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped CIDRs, got %+v", skipped)
	}
	if len(plan.NetRules) != 1 {
		t.Fatalf("expected 1 denied net rule, got %d", len(plan.NetRules))
	}
	r := plan.NetRules[0]
	if r.Allow {
		t.Error("expected allow=false for deniedCIDRs rule")
	}
	if r.DestPort != 0 {
		t.Errorf("expected deniedCIDRs rule to use port wildcard (0), got %d", r.DestPort)
	}
	const want = 0x0900000a
	if r.DestAddrV4 != want {
		t.Errorf("DestAddrV4 = 0x%08x, want 0x%08x (raw s_addr for 10.0.0.9)", r.DestAddrV4, want)
	}
}

func TestBuildPlan_NetworkRanges(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.AllowedCIDRs = []string{"10.0.0.17/24", "2001:db8::7/64", "::1/128", "::ffff:10.1.2.3/128", "::/0", "0.0.0.0/0"}
	plan, skipped, err := BuildPlan(1, p, 1)
	if err != nil || len(skipped) != 0 || len(plan.NetRules) != 6 {
		t.Fatalf("invalid network plan %v, %v, %v", plan, skipped, err)
	}
	for i, bits := range []uint8{24, 64, 128, 32, 0, 0} {
		if plan.NetRules[i].PrefixBits != bits {
			t.Fatalf("prefix %d: %+v", i, plan.NetRules[i])
		}
	}
	ns := plan.NetRules
	if ns[0].DestAddrV4 != 10 || ns[1].DestAddrV6 != ([16]byte{0x20, 1, 0xd, 0xb8}) || !ns[2].IPv6 || ns[2].DestAddrV6[15] != 1 || ns[3].IPv6 || ns[3].DestAddrV4 != 0x0302010a || !ns[4].IPv6 || ns[5].IPv6 {
		t.Fatal(ns)
	}
}

func TestBuildPlan_RejectsMalformedCIDR(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.AllowedCIDRs = []string{"not-an-ip-or-cidr"}

	_, skipped, err := BuildPlan(1, p, 0)
	if err != nil {
		t.Fatalf("BuildPlan should not itself error on a bad entry (reported via skipped instead): %v", err)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected the malformed entry to be reported as skipped, got %+v", skipped)
	}
}

func TestBuildPlan_RequireCompleteNetworkRules(t *testing.T) {
	p := minimalPolicy()
	p.Spec.NetworkEgress.DeniedCIDRs = []string{"bad", "::1"}
	if plan, skips, err := BuildPlan(1, p, 1); plan != nil || err == nil || len(skips) != 1 {
		t.Fatal("partial enforcement")
	}
	p.Spec.NetworkEgress.DeniedCIDRs = nil
	for _, port := range []int32{-1, 0, 65536} {
		p.Spec.NetworkEgress.AllowedPorts = []int32{port}
		if _, _, err := BuildPlan(1, p, 1); err == nil {
			t.Fatalf("accepted invalid port %d", port)
		}
	}
}
