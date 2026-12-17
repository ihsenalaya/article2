package gpugate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeMaps struct {
	plan   *policy.Plan
	broken bool
}

func (m *fakeMaps) ApplyPlan(p *policy.Plan) error { m.plan = p; return nil }
func (m *fakeMaps) CheckGPUPlan(p *policy.Plan) error {
	if m.broken || p != m.plan {
		return errors.New("bad maps")
	}
	return nil
}
func signed(x Statement, priv ed25519.PrivateKey) []byte {
	data, _ := json.Marshal(x)
	b, _ := json.Marshal(Envelope{Body: data, Signature: hex.EncodeToString(ed25519.Sign(priv, append([]byte(Domain), data...)))})
	return b
}
func TestAssignmentFreshness(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	a := strings.Repeat("a", 64)
	x := Statement{Session: "lab", Boot: "boot", PID: 12, Name: "test", Container: a, Binding: a, Decision: a, Policy: a, Challenge: a, Evidence: a, KeyName: "test", Issued: 100, Expires: 115}
	for _, at := range []int64{99, 100, 114, 115, 116} {
		_, err := Parse(signed(x, key), pub, time.Unix(at, 0))
		if (err == nil) != (at >= 100 && at < 115) {
			t.Fatalf("age at %d", at)
		}
	}
	for _, raw := range [][]byte{nil, []byte("{}"), append(signed(x, key), []byte("{}")...)} {
		if _, err := Parse(raw, pub, time.Unix(102, 0)); err == nil {
			t.Fatal("malformed envelope")
		}
	}
}

// The R5 replay generates these private temporary fixtures with the native D/P
// adapters. Other test runs do not have the deployment-shaped fixtures.
func TestSignedApplication(t *testing.T) {
	dir := os.Getenv("RG_R5_FIXTURES")
	if dir == "" {
		t.Skip("run protocol R5 replay for this paired fixture")
	}
	read := func(name string) []byte {
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	pub, err := hex.DecodeString(string(read("assignment.pub")))
	if err != nil {
		t.Fatal(err)
	}
	for _, arm := range []string{"grant", "withhold"} {
		for _, tc := range []string{"ok", "signature", "other-boot", "other-session", "other-key", "other-pid", "container", "other-generation", "retired", "map-residue", "changed-during", "expired", "forged-policy", "untrusted", "missing-proof", "nonce", "decision"} {
			t.Run(arm+"/"+tc, func(t *testing.T) {
				p := &api.RuntimeSecurityPolicy{}
				if err := json.Unmarshal(read(arm+".spec"), &p.Spec); err != nil {
					t.Fatal(err)
				}
				raw := read(arm + ".permit")
				x, err := Parse(raw, pub, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				local := x.expected()
				p.Generation = local.Generation
				r := trustverify.Result{Trusted: true, DecisionHash: x.Decision, PolicyHash: x.Policy, DecisionID: p.Spec.Binding.DecisionID}
				ids := []uint64{18, local.LeafID, 19}
				m := &fakeMaps{}
				switch tc {
				case "signature":
					raw[len(raw)-7] ^= 1
				case "other-boot":
					local.Boot += "!"
				case "other-session":
					local.Session += "!"
				case "other-key":
					local.KeyName += "!"
				case "other-pid":
					local.PID++
				case "container":
					local.Container += "!"
				case "other-generation":
					p.Generation++
				case "retired":
					ids = []uint64{18, 19}
				case "map-residue":
					m.broken = true
				case "expired":
					raw = read(arm + ".expired")
				case "forged-policy":
					p.Spec.DeviceAccess.AllowedDevicePaths = []string{"/dev/nvidia1"}
				case "untrusted":
					r.Trusted = false
				case "missing-proof":
					raw = nil
				case "nonce":
					raw = read(arm + ".no-nonce")
				case "decision":
					r.DecisionHash = "other"
				}
				calls := 0
				id, err := Apply(m, p, r, ids, raw, pub, func() (Local, error) {
					calls++
					if tc == "changed-during" && calls > 1 {
						local.LeafID++
					}
					return local, nil
				})
				if tc != "ok" {
					if err == nil || id != 0 {
						t.Fatal("unexpected permission")
					}
					if tc != "map-residue" && tc != "changed-during" && m.plan != nil {
						t.Fatal("written before validation")
					}
					return
				}
				if err != nil || calls != 2 || m.plan == nil || id != local.LeafID || m.plan.CgroupID != id {
					t.Fatalf("honest arm: %v", err)
				}
				allowed := false
				for _, rule := range m.plan.FileRules {
					if rule.Path == "/dev/nvidia0" {
						allowed = rule.Allow
					}
				}
				if allowed != (arm == "grant") {
					t.Fatal("wrong GPU permission")
				}
			})
		}
	}
}
