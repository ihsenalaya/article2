package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	kmeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/loader"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	crypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"
	token "github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

type recordingWriter struct {
	plan        *policy.Plan
	invalidated []uint64
}

func (r *recordingWriter) ApplyPlan(p *policy.Plan) error { r.plan = p; return nil }
func (r *recordingWriter) RevokeCgroup(id uint64) (loader.Invalidation, error) {
	r.invalidated = append(r.invalidated, id)
	return loader.Invalidation{Applied: true, BeforeNS: 1, AfterNS: 2}, nil
}

// Use an independent fixture with the operator's canonical JSON field order.
func TestSignedPolicyTransition(t *testing.T) {
	t.Run("full", func(t *testing.T) { testSignedPolicyTransition(t, false) })
	t.Run("point", func(t *testing.T) { testSignedPolicyTransition(t, true) })
}

func testSignedPolicyTransition(t *testing.T, keyed bool) {
	for _, tc := range []string{"baseline", "rule", "mode", "decisionHash", "policyHash", "revoked", "revokedRewrite", "revokedShrink", "expired", "missingToken"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			const uid = "550e8400-e29b-41d4-a716-446655440000"
			const digest = "agent@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			root := t.TempDir()
			must(os.MkdirAll(filepath.Join(root, "pod"+uid, "leaf"), 0700))
			if tc == "revokedShrink" {
				must(os.Mkdir(filepath.Join(root, "pod"+uid, "exiting"), 0700))
			}
			pub, priv, err := crypto.GenerateEd25519KeyPair()
			must(err)
			monitor, signer, err := crypto.GenerateEd25519KeyPair()
			must(err)
			now := time.Now().Unix()
			payload := token.Payload{DecisionID: "lab/decision", DecisionVersion: 1, DecisionEpoch: 1, DecisionNonce: "fixture",
				PodUID: uid, NodeIdentity: "node", IssuedAt: now, ExpiresAt: now + 300,
				ExecPolicyRequest: &token.ExecPolicyRequest{DefaultAction: "deny", AllowedPaths: []string{"/witness"}, EnforcementMode: "enforce"}}
			raw, err := json.Marshal(payload)
			must(err)
			signed, err := json.Marshal(token.Token{Payload: payload, Signature: crypto.Ed25519Sign(priv, raw)})
			must(err)
			dec := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "aiops.imperium.io/v1alpha1", "kind": "AIPlacementDecision",
				"metadata": map[string]any{"name": "decision", "namespace": "lab"},
				"spec":     map[string]any{"targetRef": map[string]any{"name": "pod", "namespace": "lab"}},
				"status":   map[string]any{"decision": "allow"}}}
			dec.SetAnnotations(map[string]string{token.AnnotationKey: string(signed)})
			cm := &core.ConfigMap{ObjectMeta: meta.ObjectMeta{Name: "trust", Namespace: "lab"}, Data: map[string]string{"key": hex.EncodeToString(pub)}}
			pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: "pod", Namespace: "lab", UID: uid}, Spec: core.PodSpec{NodeName: "node"}}
			spec := api.RuntimeSecurityPolicySpec{
				PlacementDecisionRef: api.ObjectReference{Name: "decision", Namespace: "lab"},
				TargetRef:            api.ObjectReference{Name: "pod", Namespace: "lab"},
				Binding:              api.PlacementBinding{DecisionID: payload.DecisionID, DecisionEpoch: 1, DecisionVersion: 1, DecisionNonce: "fixture", PodUID: uid, NodeIdentity: "node"},
				EnforcementMode:      "enforce", Exec: api.ExecPolicy{AllowedPaths: []string{"/witness"}, DefaultAction: "deny"},
				FileAccess: api.FileAccessPolicy{DefaultAction: "deny"}, NetworkEgress: api.NetworkEgressPolicy{DefaultAction: "deny"},
				DeviceAccess: api.DeviceAccessPolicy{DefaultAction: "deny"}, AgentIntegrity: api.AgentIntegritySpec{ExpectedImageDigest: digest}}
			spec.Derivation.DecisionHash, err = crypto.CanonicalSHA256Hex(payload)
			must(err)
			material := struct {
				PlacementDecisionRef api.ObjectReference     `json:"placementDecisionRef"`
				TargetRef            api.ObjectReference     `json:"targetRef"`
				Binding              api.PlacementBinding    `json:"binding,omitempty"`
				EnforcementMode      string                  `json:"enforcementMode"`
				Exec                 api.ExecPolicy          `json:"exec"`
				FileAccess           api.FileAccessPolicy    `json:"fileAccess"`
				NetworkEgress        api.NetworkEgressPolicy `json:"networkEgress"`
				DeviceAccess         api.DeviceAccessPolicy  `json:"deviceAccess"`
				AgentIntegrity       api.AgentIntegritySpec  `json:"agentIntegrity"`
				BPFLock              api.BPFLockSpec         `json:"bpfLock,omitempty"`
				RevocationTTLSeconds int32                   `json:"revocationTTLSeconds,omitempty"`
			}{PlacementDecisionRef: spec.PlacementDecisionRef, TargetRef: spec.TargetRef, Binding: spec.Binding, EnforcementMode: spec.EnforcementMode, Exec: spec.Exec, FileAccess: spec.FileAccess, NetworkEgress: spec.NetworkEgress, DeviceAccess: spec.DeviceAccess, AgentIntegrity: spec.AgentIntegrity}
			spec.Derivation.PolicyHash, err = crypto.CanonicalSHA256Hex(material)
			must(err)
			trusted := spec.Derivation
			p := &api.RuntimeSecurityPolicy{ObjectMeta: meta.ObjectMeta{Name: "policy", Namespace: "lab", Generation: 1}, Spec: spec}
			scheme := runtime.NewScheme()
			must(core.AddToScheme(scheme))
			must(api.AddToScheme(scheme))
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(dec, cm, pod, p).WithStatusSubresource(p, &api.RuntimePlacementEvidence{}).Build()
			tracker := newPodTracker(root)
			acc := newAccumulator()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			trust := trustConfig{enabled: true, namespace: "lab", cmName: "trust", cmKey: "key", agentImageDigest: digest,
				pinPath: filepath.Join(root, "pin"), ledger: trustverify.NewReplayLedger()}
			writer := &recordingWriter{}
			key := types.NamespacedName{Name: "policy", Namespace: "lab"}
			run := func() trackedPod {
				*writer = recordingWriter{}
				if keyed {
					reconcilePolicies(ctx, logger, c, writer, tracker, acc, "node", lsmdetect.ModeEnforce, trust, nil, &key)
				} else {
					reconcileOnce(ctx, logger, c, writer, tracker, acc, "node", lsmdetect.ModeEnforce, trust)
				}
				info, ok := tracker.tracked[key]
				if !ok || info.podUID != uid {
					t.Fatal("missing reconciliation or identity mismatch")
				}
				return info
			}
			initial := run()
			plan := writer.plan
			if plan == nil {
				t.Fatal("missing initial grant")
			}
			if plan.Config.EnforcementMode != 1 || len(plan.ExecRules) != 1 || !plan.ExecRules[0].Allow || initial.revokedAt != nil {
				t.Fatal("invalid baseline")
			}
			must(c.Get(ctx, key, p))
			switch tc {
			case "expired", "missingToken":
				must(c.Get(ctx, types.NamespacedName{Name: "decision", Namespace: "lab"}, dec))
				if tc == "expired" {
					old := payload
					old.IssuedAt = now - 120
					old.ExpiresAt = now - 60
					data, err := json.Marshal(old)
					must(err)
					stale, err := json.Marshal(token.Token{Payload: old, Signature: crypto.Ed25519Sign(priv, data)})
					must(err)
					dec.SetAnnotations(map[string]string{token.AnnotationKey: string(stale)})
				} else {
					dec.SetAnnotations(nil)
				}
				must(c.Update(ctx, dec))
			case "rule":
				p.Spec.Exec.AllowedPaths = append(p.Spec.Exec.AllowedPaths, "/extra")
			case "mode":
				p.Spec.EnforcementMode = "audit"
			case "decisionHash":
				p.Spec.Derivation.DecisionHash = strings.Repeat("b", 64)
			case "policyHash":
				p.Spec.Derivation.PolicyHash = strings.Repeat("c", 64)
			case "revoked", "revokedRewrite", "revokedShrink":
				if tc == "revokedShrink" {
					must(os.Remove(filepath.Join(root, "pod"+uid, "exiting")))
				}
				must(c.Get(ctx, types.NamespacedName{Name: "decision", Namespace: "lab"}, dec))
				must(unstructured.SetNestedField(dec.Object, "revoked", "status", "decision"))
				must(c.Update(ctx, dec))
				if tc == "revokedRewrite" {
					// Model derivePolicySpec(decision, nil) after status revocation.
					p.Spec.Binding = api.PlacementBinding{}
					p.Spec.Derivation = api.PolicyDerivationTrace{}
					p.Spec.Exec.AllowedPaths = nil
					p.Spec.EnforcementMode = "audit"
				}
			}
			badToken := tc == "expired" || tc == "missingToken"
			if tc != "baseline" && tc != "revoked" && tc != "revokedShrink" && !badToken {
				p.Generation++
				must(c.Update(ctx, p))
			}
			info := run()
			if info.policyGeneration != p.Generation {
				t.Fatal("generation mismatch")
			}
			rejected := badToken || tc == "mode" || tc == "rule" || strings.HasPrefix(tc, "revoked")
			must(c.Get(ctx, key, p))
			must(c.Get(ctx, types.NamespacedName{Name: "pod", Namespace: "lab"}, pod))
			ready := kmeta.FindStatusCondition(p.Status.Conditions, enforcementReadyConditionType)
			if ready == nil || ready.ObservedGeneration != p.Generation {
				t.Fatal("missing readiness")
			}
			if rejected {
				if tc == "revokedShrink" && (len(initial.cgroupIDs) != 2 || len(info.cgroupIDs) != 1) {
					t.Fatal("missing leaf change during signed revocation")
				}
				if writer.plan != nil || !slices.Equal(writer.invalidated, initial.cgroupIDs) {
					t.Fatal("failed to invalidate original cgroup")
				}
				if ready.Status != meta.ConditionFalse || p.Status.EnforcementReadyAt != nil || pod.Annotations[enforcementReadyAnnotation] != "" || pod.Annotations[enforcementPolicyAnnotation] != "" {
					t.Fatal("stale readiness after rejection")
				}
			} else {
				plan = writer.plan
				if ready.Status != meta.ConditionTrue || plan == nil || plan.Config.EnforcementMode != 1 || len(plan.ExecRules) != 1 || !plan.ExecRules[0].Allow || len(writer.invalidated) > 0 {
					t.Fatal("unexpected permission change")
				}
			}
			_, _, ok := emitEvidence(ctx, logger, c, key, info, acc, signer, digest, "node", "lab", api.EvidenceModeSimulated, "epoch", "hooks", time.Now(), 0, 0)
			if !ok {
				t.Fatal("no evidence")
			}
			var report api.RuntimePlacementEvidence
			must(c.Get(ctx, key, &report))
			must(evidence.Verify(monitor, evidence.PayloadFromObject(&report), evidence.SignatureFromObject(&report)))
			s := report.Status
			if !rejected && s.AuthorizationState != "authorized" {
				t.Fatal("missing authorized verdict")
			}
			if (badToken || tc == "rule" || tc == "mode") && s.AuthorizationState != "unknown" {
				t.Fatal("false grant")
			}
			if s.PodUID != uid || s.PolicyGeneration != p.Generation {
				t.Fatal("evidence binding mismatch")
			}
			if s.DecisionHash != trusted.DecisionHash || s.PolicyHash != trusted.PolicyHash {
				t.Error("evidence hash differs from original signed derivation")
			}
			if strings.HasPrefix(tc, "revoked") && (s.AuthorizationState != "revoked" || s.RevokedAt == nil || s.DecisionID != payload.DecisionID) {
				t.Errorf("status revocation reported as %s", s.AuthorizationState)
			}
			if strings.HasPrefix(tc, "revoked") {
				again := run()
				if info.revokedAt == nil || again.revokedAt == nil || !again.revokedAt.Equal(*info.revokedAt) || !again.lastAuthSync.Equal(initial.lastAuthSync) {
					t.Error("revocation time or last verified sync changed across polls")
				}
			}
			if rejected {
				// A fresh successful verification restores readiness for this UID.
				dec.SetAnnotations(map[string]string{token.AnnotationKey: string(signed)})
				must(unstructured.SetNestedField(dec.Object, "allow", "status", "decision"))
				must(c.Update(ctx, dec))
				p.Spec = spec
				p.Generation++
				must(c.Update(ctx, p))
				renewed := run()
				if renewed.revokedAt != nil || renewed.authorizationUnknown || writer.plan == nil {
					t.Fatal("fresh grant failed")
				}
			}
		})
	}
}

type partialWriter struct{ recordingWriter }

func (w *partialWriter) RevokeCgroup(id uint64) (loader.Invalidation, error) {
	inv, err := w.recordingWriter.RevokeCgroup(id)
	if id == 10 {
		return loader.Invalidation{}, os.ErrPermission
	}
	return inv, err
}

func TestInvalidationAttemptsAllLeaves(t *testing.T) {
	writer := &partialWriter{}
	if invalidate(slog.New(slog.NewTextHandler(io.Discard, nil)), writer, types.NamespacedName{Name: "p"}, []uint64{10, 20}, "status") {
		t.Fatal("partial failure treated as success")
	}
	if len(writer.invalidated) != 2 || writer.invalidated[1] != 20 {
		t.Fatal("second cgroup was skipped")
	}
}
