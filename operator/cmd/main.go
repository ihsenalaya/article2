/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"math"
	"os"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/util/flowcontrol"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/controller"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	//+kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(aiopsv1alpha1.AddToScheme(scheme))
	utilruntime.Must(upstream.AddToScheme(scheme))
	//+kubebuilder:scaffold:scheme
}

func main() {
	var metricsAddr string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var trustAnchorNamespace string
	var trustAnchorConfigMapName string
	var trustAnchorConfigMapKey string
	var agentImageDigest string
	// Each changed grant normally requires four calls (read and write
	// the ledger, write the policy, publish status). At 10 grants/s this
	// is 40 requests/s. Allow 50% headroom and 1.5 s of burst capacity.
	// This is an operator budget, independent of the number of workers.
	apiQPS := flag.Int("kube-api-qps", 60, "Kubernetes API client rate limit for the operator (requests per second).")
	apiBurst := flag.Int("kube-api-burst", 90, "Kubernetes API client burst capacity for the operator (requests).")
	requireOwner := flag.Bool("require-owner", false, "reject decisions without signed OPA owner requirements on this dedicated deployment")
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "The address the metric endpoint binds to.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", false,
		"If set the metrics endpoint is served securely")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&trustAnchorNamespace, "trust-anchor-namespace", envOrDefault("TRUST_ANCHOR_NAMESPACE", "aiops-system"),
		"Namespace of the ConfigMap holding article 1's scheduler Ed25519 public key.")
	flag.StringVar(&trustAnchorConfigMapName, "trust-anchor-configmap", envOrDefault("TRUST_ANCHOR_CONFIGMAP_NAME", "attestation-scheduler-public-key"),
		"Name of the ConfigMap holding article 1's scheduler Ed25519 public key.")
	flag.StringVar(&trustAnchorConfigMapKey, "trust-anchor-configmap-key", envOrDefault("TRUST_ANCHOR_CONFIGMAP_KEY", "publicKeyHex"),
		"Key within the trust anchor ConfigMap holding the hex-encoded Ed25519 public key.")
	flag.StringVar(&agentImageDigest, "agent-image-digest", os.Getenv("AGENT_IMAGE_DIGEST"),
		"Pinned digest (repo@sha256:...) of the node eBPF agent DaemonSet image. Required: "+
			"the Operator refuses to generate RuntimeSecurityPolicy objects without it (agent integrity requirement).")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancelation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	tlsOpts := []func(*tls.Config){}
	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: tlsOpts,
	})

	if *apiQPS <= 0 || *apiBurst <= 0 || *apiQPS > math.MaxInt32 || *apiBurst > math.MaxInt32 {
		fmt.Fprintln(os.Stderr, "--kube-api-qps and --kube-api-burst must be positive 32-bit integers")
		os.Exit(2)
	}
	cfg := ctrl.GetConfigOrDie()
	cfg.QPS = float32(*apiQPS)
	cfg.Burst = *apiBurst
	// Share a single bucket across controller-runtime's per-kind REST
	// clients and its uncached reader instead of granting each a budget.
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress:   metricsAddr,
			SecureServing: secureMetrics,
			TLSOpts:       tlsOpts,
		},
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "a63b8c7f.imperium.io",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	if agentImageDigest == "" {
		setupLog.Info("WARNING: --agent-image-digest / AGENT_IMAGE_DIGEST is unset — " +
			"the AIPlacementDecision controller will not generate any RuntimeSecurityPolicy " +
			"until it is set (agent integrity requirement, wired once Phase 4 builds the agent image)")
	}
	if err = (&controller.AIPlacementDecisionReconciler{
		Client:                   mgr.GetClient(),
		TrustAnchorNamespace:     trustAnchorNamespace,
		TrustAnchorConfigMapName: trustAnchorConfigMapName,
		TrustAnchorConfigMapKey:  trustAnchorConfigMapKey,
		AgentImageDigest:         agentImageDigest,
		E10StrictRetirement:      os.Getenv("RG_E10_STRICT_RETIREMENT") == "true",
		RequireOwner:             *requireOwner,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "AIPlacementDecision")
		os.Exit(1)
	}
	if err = (&controller.RuntimeSecurityPolicyReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "RuntimeSecurityPolicy")
		os.Exit(1)
	}
	if err = (&controller.RuntimePlacementEvidenceReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "RuntimePlacementEvidence")
		os.Exit(1)
	}
	//+kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// envOrDefault returns the named environment variable's value, or fallback if unset/empty.
func envOrDefault(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
