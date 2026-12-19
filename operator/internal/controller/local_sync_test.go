package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metrics "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	platformcrypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

// TestLocalOperatorSync exercises the API, informers and status publication
// only. No worker runs here. Set RG_LOCAL_OPERATOR_SYNC to an unused absolute
// JSONL path to opt in. Each observation is relative to one monotonic origin.
// Intermediate revisions may coalesce. Record every watch event and require
// convergence on the exact signed decision at the end of each series.
// RG_LOCAL_OPERATOR_LONG=1 extends the 10 Hz series to 600 submissions.
func TestLocalOperatorSync(t *testing.T) {
	path := os.Getenv("RG_LOCAL_OPERATOR_SYNC")
	if path == "" {
		t.Skip("set RG_LOCAL_OPERATOR_SYNC to a new JSONL output path")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("RG_LOCAL_OPERATOR_SYNC must be absolute")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	burstCount := 30
	if os.Getenv("RG_LOCAL_OPERATOR_LONG") == "1" {
		burstCount = 600
	}
	assets, ok := envtestAssetsDirectory()
	if !ok {
		t.Fatalf("local envtest assets missing in %s", assets)
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	defer func() { must(out.Close()) }()
	raw := json.NewEncoder(out)
	ctrl.SetLogger(zap.New())
	useExisting := false
	lab := &envtest.Environment{
		UseExistingCluster: &useExisting, BinaryAssetsDirectory: assets, ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{"../../config/crd/bases", "../../../deploy/kind/upstream-aiplacementdecision-crd.yaml"},
	}
	cfg, err := lab.Start()
	must(err)
	defer func() { must(lab.Stop()) }()
	scheme := newTestScheme(t)
	c, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	must(err)
	managerCfg := rest.CopyConfig(cfg)
	managerCfg.QPS, managerCfg.Burst = 60, 90
	managerCfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(managerCfg.QPS, managerCfg.Burst)
	mgr, err := ctrl.NewManager(managerCfg, ctrl.Options{Scheme: scheme, Metrics: metrics.Options{BindAddress: "0"}})
	must(err)
	const ns = "default"
	r := &AIPlacementDecisionReconciler{
		Client: mgr.GetClient(), AgentImageDigest: testAgentImageDigest,
		TrustAnchorNamespace: ns, TrustAnchorConfigMapName: "public", TrustAnchorConfigMapKey: "hex",
	}
	must(r.SetupWithManager(mgr))
	must((&RuntimeSecurityPolicyReconciler{Client: mgr.GetClient(), Scheme: scheme}).SetupWithManager(mgr))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		must(<-stopped)
	}()
	pub, priv, err := platformcrypto.GenerateEd25519KeyPair()
	must(err)
	must(c.Create(ctx, trustAnchorConfigMap(ns, "public", "hex", platformcrypto.PubKeyToHex(pub))))
	stream, err := c.Watch(ctx, &api.RuntimeSecurityPolicyList{}, client.InNamespace(ns))
	must(err)
	defer stream.Stop()

	d := &upstream.AIPlacementDecision{
		ObjectMeta: metav1.ObjectMeta{Name: "local-sync", Namespace: ns, Annotations: map[string]string{}},
		Spec: upstream.AIPlacementDecisionSpec{
			TargetRef: upstream.ObjectRef{Name: "local-cpu"}, PolicyRef: upstream.ObjectRef{Name: "local-policy"},
		},
	}
	origin := time.Now()
	must(raw.Encode(map[string]any{
		"event": "setup", "utc": origin.UTC(), "scope": "envtest-operator-only",
		"qps": managerCfg.QPS, "burst": managerCfg.Burst, "profile": "alternating-file-rules",
		"count_10hz": burstCount,
	}))
	// Timestamp watch delivery independently of the issuer's API calls.
	type observation struct {
		at    time.Duration
		event watch.Event
	}
	events := make(chan observation, 128)
	go func() {
		defer close(events)
		for ev := range stream.ResultChan() {
			select {
			case events <- observation{time.Since(origin), ev}:
			case <-ctx.Done():
				return
			}
		}
	}()
	hashes := map[int64]string{}
	fileRule := func(v int64) string { return fmt.Sprintf("/model/inputs/batch-%d", v%2) }
	var version, confirmed int64
	seen := 0
	observe := func(obs observation, open bool) {
		p, ok := obs.event.Object.(*api.RuntimeSecurityPolicy)
		if !open || !ok {
			t.Fatalf("unexpected end or watch event: %v", obs.event.Type)
		}
		v := p.Spec.Binding.DecisionVersion
		verified := meta.FindStatusCondition(p.Status.Conditions, "Verified")
		ready := meta.FindStatusCondition(p.Status.Conditions, "Ready")
		must(raw.Encode(map[string]any{
			"event": "watch", "type": obs.event.Type, "seen_ns": obs.at,
			"version": v, "rv": p.ResourceVersion, "generation": p.Generation,
			"hash": p.Spec.Derivation.DecisionHash, "fileAccess": p.Spec.FileAccess, "status": p.Status,
		}))
		if p.Status.AppliedPolicyGeneration != 0 || p.Status.EnforcementReadyAt != nil {
			t.Fatal("operator asserted enforcement in an environment without a worker")
		}
		// The initial status write may follow the creation event.
		if v == 0 && confirmed == 0 && (p.Status.Decision == "" || p.Status.Decision == "pending") {
			return
		}
		if v == 0 || v > version || v < confirmed || p.Spec.Derivation.DecisionHash != hashes[v] {
			t.Fatalf("unexpected binding at decision %d", v)
		}
		files := p.Spec.FileAccess
		if files.DefaultAction != "deny" || len(files.AllowedPathPrefixes) != 1 || files.AllowedPathPrefixes[0] != fileRule(v) {
			t.Fatalf("unexpected derived file policy at decision %d", v)
		}
		if p.Generation != p.Status.ObservedGeneration {
			return
		}
		if p.Status.Decision != "active" || p.Status.VerificationStatus != api.VerificationStatusVerified ||
			verified == nil || verified.ObservedGeneration != p.Generation || verified.Status != metav1.ConditionTrue ||
			ready == nil || ready.ObservedGeneration != p.Generation || ready.Status != metav1.ConditionTrue {
			t.Fatalf("inconsistent status at generation %d: %+v", p.Generation, p.Status)
		}
		if v > confirmed {
			confirmed = v
			seen++
		}
	}
	for _, level := range []struct {
		hz       float64
		count    int
		interval time.Duration
	}{{0, 1, 0}, {0.1, 3, 10 * time.Second}, {1, 5, time.Second}, {10, burstCount, 100 * time.Millisecond}} {
		first := version + 1
		seen = 0
		base := time.Now()
		for i := 0; i < level.count; i++ {
			version++
			p := validPlacementPayload(time.Now(), "default/local-sync", version, fmt.Sprintf("n-%d", version))
			p.FilePolicyRequest = &token.FilePolicyRequest{DefaultAction: "deny", AllowedPaths: []string{fileRule(version)}}
			hashes[version], err = platformcrypto.CanonicalSHA256Hex(p)
			must(err)
			d.Annotations[token.AnnotationKey] = mintToken(t, priv, p)
			target := base.Add(time.Duration(i) * level.interval)
			// Consume the watch continuously, including between scheduled
			// requests. A long burst must never fill the observation queue.
			slot := time.NewTimer(time.Until(target))
		waitForSlot:
			for {
				select {
				case obs, open := <-events:
					observe(obs, open)
				case <-slot.C:
					break waitForSlot
				}
			}
			start := time.Since(origin)
			if version == 1 {
				must(c.Create(ctx, d))
				d.Status.Decision = "allow"
				err = c.Status().Update(ctx, d)
			} else {
				err = c.Update(ctx, d)
			}
			must(raw.Encode(map[string]any{
				"event": "issue", "hz": level.hz, "version": version, "rule": fileRule(version),
				"target_ns": target.Sub(origin), "start_ns": start, "end_ns": time.Since(origin),
				"accepted": err == nil, "rv": d.ResourceVersion, "hash": hashes[version],
			}))
			must(err)
		}
		converged := time.After(20 * time.Second)
		for confirmed < version {
			select {
			case <-converged:
				t.Fatalf("latest verified decision %d, wanted %d", confirmed, version)
			case obs, open := <-events:
				observe(obs, open)
			}
		}
		var cm corev1.ConfigMap
		must(c.Get(ctx, client.ObjectKey{Namespace: ns, Name: DecisionLedgerConfigMapName}, &cm))
		var row decisionLedgerEntry
		must(json.Unmarshal([]byte(cm.Data[decisionLedgerKey("default/local-sync")]), &row))
		must(raw.Encode(map[string]any{"event": "ledger", "hz": level.hz, "seen_ns": time.Since(origin), "entry": row}))
		if row.DecisionVersion != version || row.SourceUID != string(d.UID) {
			t.Fatalf("ledger mismatch at version %d", version)
		}
		t.Logf("%g Hz (0 = warm-up), versions %d through %d, verified %d/%d, final version %d", level.hz, first, version, seen, level.count, confirmed)
	}
}
