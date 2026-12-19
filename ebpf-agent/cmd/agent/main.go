// Command agent is the Runtime Guard node eBPF agent entrypoint: it loads
// the compiled BPF programs (audit-only tracepoints or enforce-capable LSM
// hooks, depending on whether this node's kernel has BPF-LSM active),
// resolves RuntimeSecurityPolicy objects targeting pods on this node to
// their cgroup IDs, writes the corresponding BPF policy maps, and emits
// signed RuntimePlacementEvidence.
//
// CPU policy generation changes wake the same worker that periodically
// revalidates the full policy set. Watch payloads are hints, never grants.
package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/flowcontrol"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/evidence"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/bpfobjs"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/cgroupmap"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/loader"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/lsmdetect"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
)

// monotonicRawNs reads CLOCK_MONOTONIC_RAW, the node-local userspace clock
// this campaign uses for t_p (see artifacts/timing/timestamp-semantics.md).
// It is only ever compared against another CLOCK_MONOTONIC_RAW reading on
// the SAME node -- never across nodes, and never directly against
// bpf_ktime_get_ns() readings without accounting for the two clocks' small
// documented skew (both are monotonic-since-boot, but CLOCK_MONOTONIC_RAW is
// not NTP-frequency-adjusted while the clock bpf_ktime_get_ns() reads from
// is; see the timestamp-semantics doc for the measured magnitude).
func monotonicRawNs() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts); err != nil {
		return 0
	}
	return unix.TimespecToNsec(ts)
}

const (
	enforcementReadyConditionType = "EnforcementReady"
	enforcementReadyReason        = "PolicyApplied"
	enforcementReadyAnnotation    = "runtime-guard.ai/enforcement-ready-at"
	enforcementPolicyAnnotation   = "runtime-guard.ai/enforcement-policy"

	// injectReadyDelayAnnotation is a Task 04-A2 test-harness-only pod
	// annotation (value: integer milliseconds) that artificially delays this
	// specific pod's first policy application. See its use in reconcileOnce.
	injectReadyDelayAnnotation = "experiment.article2.io/inject-ready-delay-ms"
)

func main() {
	// BENCHMARK-ONLY (see common.h's BENCH_MODE_* doc comment and
	// artifacts/bpf_lsm_enforcement_overhead/): the agent's own container
	// image is distroless (no shell, no coreutils), so `kubectl exec <pod>
	// -- sh -c '...'` cannot write/poll the benchmark control files from
	// outside. This binary doubles as its own control-client: `kubectl exec
	// <agent-pod> -- /agent bench-cmd "<command>"` writes directly to the
	// same control dir the running agent process's benchmarkControlLoop
	// polls, waits for its ack file, prints it, and exits -- before any of
	// the normal flag parsing/server startup below ever runs. Only reachable
	// by deliberately invoking this exact subcommand; the normal
	// `/agent --node-name=... ...` entrypoint is completely unaffected.
	if len(os.Args) > 1 && os.Args[1] == "bench-cmd" {
		os.Exit(runBenchmarkCommandClient(os.Args[2:]))
	}

	var (
		nodeName                 = flag.String("node-name", os.Getenv("NODE_NAME"), "Kubernetes node name this agent runs on (required, usually Downward API spec.nodeName)")
		cgroupRoot               = flag.String("cgroup-root", envOrDefault("CGROUP_ROOT", "/sys/fs/cgroup"), "cgroup v2 root mount point")
		lsmPath                  = flag.String("lsm-path", envOrDefault("LSM_PATH", lsmdetect.DefaultLSMPath), "path to the active LSM list (/sys/kernel/security/lsm)")
		pollInterval             = flag.Duration("poll-interval", 5*time.Second, "how often to re-list RuntimeSecurityPolicy objects and refresh maps")
		evidenceInterval         = flag.Duration("evidence-interval", 30*time.Second, "how often to emit signed RuntimePlacementEvidence per tracked pod")
		agentImageDigest         = flag.String("agent-image-digest", os.Getenv("AGENT_IMAGE_DIGEST"), "this agent's own running image digest (repo@sha256:...), stamped into evidence for the Janus-style integrity chain")
		gpuPermit                = flag.String("gpu-permit-file", "", "root-protected signed assignment from the external GPU verifier")
		gpuSession               = flag.String("gpu-session", "", "independent session identifier")
		gpuKey                   = flag.String("gpu-verifier-key-hex", "", "independent Ed25519 public key for GPU assignments")
		tpmPin                   = flag.String("tpm-pin-file", "", "protected verifier pin for the TPM evidence key, exclusive with software keys")
		localKeyDir              = flag.String("node-key-dir", "", "root-only persistent directory for a node-local signing key")
		signingKeyHex            = flag.String("signing-key-hex", os.Getenv("AGENT_SIGNING_KEY_HEX"), "hex-encoded Ed25519 private key seed used to sign RuntimePlacementEvidence")
		bpfLockEnabled           = flag.Bool("bpf-lock-enabled", os.Getenv("BPF_LOCK_ENABLED") == "true", "engage the BPF-lock LSM hook after loading (only takes effect in enforce mode)")
		evidenceNamespace        = flag.String("evidence-namespace", envOrDefault("EVIDENCE_NAMESPACE", "aiops-system"), "namespace to create RuntimePlacementEvidence objects in")
		watchRevocation          = flag.Bool("watch-revocation", os.Getenv("WATCH_REVOCATION") == "true", "also handle policy deletion directly on the watch thread")
		watchUpdates             = flag.Bool("watch-updates", os.Getenv("WATCH_UPDATES") != "false", "reconcile changed CPU policies between full polls (disabled for GPU and benchmark profiles)")
		kubeQPS                  = flag.Int("kube-api-qps", 120, "node API requests per second when CPU update watch is enabled")
		kubeBurst                = flag.Int("kube-api-burst", 180, "node API burst when CPU update watch is enabled")
		trustAnchorNamespace     = flag.String("trust-anchor-namespace", envOrDefault("TRUST_ANCHOR_NAMESPACE", "aiops-system"), "Task 11: namespace of the ConfigMap holding the scheduler's Ed25519 public key, for worker-side D->P validation")
		trustAnchorConfigMapName = flag.String("trust-anchor-configmap", envOrDefault("TRUST_ANCHOR_CONFIGMAP_NAME", "attestation-scheduler-public-key"), "Task 11: name of the trust-anchor ConfigMap (same one the operator's own controller reads)")
		trustAnchorConfigMapKey  = flag.String("trust-anchor-configmap-key", envOrDefault("TRUST_ANCHOR_CONFIGMAP_KEY", "publicKeyHex"), "Task 11: key within the trust-anchor ConfigMap holding the hex-encoded public key")
		workerTrustValidation    = flag.Bool("worker-trust-validation", os.Getenv("WORKER_TRUST_VALIDATION") != "false", "Task 11: independently verify each RuntimeSecurityPolicy against its source AIPlacementDecision (signature, freshness, anti-replay, hash(P_received)==hash(derive(D))) before trusting it; policies that fail get a safe deny-all plan instead of their own (possibly tampered) rules. Default true; --worker-trust-validation=false reproduces the pre-Task-11 behavior for comparison")
		trustAnchorPinPath       = flag.String("trust-anchor-pin-path", envOrDefault("TRUST_ANCHOR_PIN_PATH", "/var/lib/runtime-guard-agent/trust-anchor.pin"), "Task 12 follow-up: local, node-persistent file used to Trust-On-First-Use-pin the scheduler's public key, so an unannounced trust-anchor-ConfigMap change (compromise or unauthorized rotation) is detected and refused instead of silently trusted. See trustverify.LoadTrustAnchorTOFU's doc comment for exactly what this does and does not defend against")
		replayLedgerPath         = flag.String("replay-ledger-path", envOrDefault("REPLAY_LEDGER_PATH", "/var/lib/runtime-guard-agent/replay-ledger.json"), "Task 12 follow-up: local, node-persistent file used to persist the anti-replay ledger across agent restarts on the same node (previously in-memory only, reset on every restart)")
		benchmarkModeEnabled     = flag.Bool("benchmark-mode-enabled", os.Getenv("BENCHMARK_MODE_ENABLED") == "true", "BENCHMARK-ONLY (artifacts/bpf_lsm_enforcement_overhead/): opt-in local-filesystem control surface letting the benchmark orchestration detach/reattach one LSM hook or set a cgroup's benchmark_mode, via `kubectl exec` writing to --benchmark-control-dir. Default false: no effect on any production deployment")
		benchmarkControlDir      = flag.String("benchmark-control-dir", envOrDefault("BENCHMARK_CONTROL_DIR", "/tmp/benchctl"), "BENCHMARK-ONLY: directory the benchmark control loop polls for commands (only read/created when --benchmark-mode-enabled)")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if *nodeName == "" {
		logger.Error("node-name is required (set NODE_NAME via Downward API)")
		os.Exit(1)
	}
	if *agentImageDigest == "" {
		logger.Error("agent-image-digest is required (Janus-style agent integrity requirement: the agent must know, and report, its own running digest)")
		os.Exit(1)
	}
	signingKey, closeKey, err := selectEvidenceSource(*localKeyDir, *signingKeyHex, *tpmPin)
	if err != nil {
		logger.Error("invalid signing key", "error", err)
		os.Exit(1)
	}

	defer closeKey()
	mode := lsmdetect.DetermineMode(*lsmPath)
	gpu, err := newGPUSource(*gpuPermit, *gpuSession, *gpuKey, *tpmPin, *cgroupRoot, *trustAnchorPinPath, mode, *workerTrustValidation, *benchmarkModeEnabled, *pollInterval)
	if err != nil {
		logger.Error("GPU verifier configuration", "error", err)
		os.Exit(1)
	}
	if *tpmPin != "" && mode != lsmdetect.ModeEnforce {
		logger.Error("TPM profile requires active BPF-LSM")
		os.Exit(1)
	}
	updateWatch := *watchUpdates && gpu == nil && !*benchmarkModeEnabled
	if updateWatch && (*kubeQPS <= 0 || *kubeBurst <= 0) {
		logger.Error("kube-api-qps and kube-api-burst must be positive")
		os.Exit(1)
	}
	logger.Info("determined enforcement mode", "mode", mode, "lsmPath", *lsmPath)

	bpfAgent, err := loader.Load(mode)
	if err != nil {
		logger.Error("failed to load BPF programs", "error", err)
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			// The default %v/Error() output truncates to a short tail —
			// print the complete verifier log so a rejection is actually
			// diagnosable instead of guessed at. See EXPERIMENTS_LOG.md
			// Phase 4 for why this was added (several verifier rejections
			// needed the full trace to root-cause, not the summary).
			fmt.Printf("=== full verifier log ===\n%+v\n=== end verifier log ===\n", verr)
		}
		os.Exit(1)
	}
	defer bpfAgent.Close()

	if *bpfLockEnabled && mode == lsmdetect.ModeEnforce {
		if err := bpfAgent.EnableBPFLock(); err != nil {
			logger.Error("failed to engage BPF-lock", "error", err)
			os.Exit(1)
		}
		logger.Info("BPF-lock engaged: further BPF program loads on this node will be denied")
	} else if *bpfLockEnabled {
		logger.Warn("bpf-lock-enabled was requested but mode is audit (BPF-LSM inactive) — BPF-lock requires enforce mode, skipping")
	}

	scheme := runtime.NewScheme()
	if err := aiopsv1alpha1.AddToScheme(scheme); err != nil {
		logger.Error("register scheme", "error", err)
		os.Exit(1)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		logger.Error("register scheme", "error", err)
		os.Exit(1)
	}
	restConfig, err := config.GetConfig()
	if err != nil {
		logger.Error("get kubeconfig", "error", err)
		os.Exit(1)
	}
	if updateWatch {
		// Share a single request budget across REST clients, including the
		// evidence writer. A busy update can require eight API requests
		// (four lookups, two readiness writes and first-event GET/UPDATE).
		restConfig.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(float32(*kubeQPS), *kubeBurst)
		logger.Info("CPU policy update watch enabled", "qps", *kubeQPS, "burst", *kubeBurst)
	}
	k8sClient, err := client.New(restConfig, client.Options{Scheme: scheme})
	if err != nil {
		logger.Error("create Kubernetes client", "error", err)
		os.Exit(1)
	}
	var watchClient client.WithWatch
	if *watchRevocation || updateWatch {
		watchClient, err = client.NewWithWatch(restConfig, client.Options{Scheme: scheme})
		if err != nil {
			logger.Error("create watch-capable Kubernetes client", "error", err)
			os.Exit(1)
		}
	}

	acc := newAccumulator()
	go func() {
		if err := bpfAgent.ReadEvents(acc.handle); err != nil {
			logger.Error("ring buffer reader stopped", "error", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tracker := newPodTracker(*cgroupRoot)

	monitorEpoch := newMonitorEpoch()
	digest := hookSetDigest(mode, *bpfLockEnabled && mode == lsmdetect.ModeEnforce)
	logger.Info("monitor identity", "monitorEpoch", monitorEpoch, "hookSetDigest", digest)

	ledger, err := trustverify.NewReplayLedgerPersistent(*replayLedgerPath)
	if err != nil {
		// Fail-safe direction: an unreadable/corrupt persisted ledger must
		// not silently fall back to a fresh (i.e. weaker) in-memory ledger
		// that has forgotten what it previously rejected -- that would
		// quietly reopen the exact replay window persistence exists to
		// close. Refuse to start instead, the same way a bad signing-key
		// or missing node-name already does above.
		logger.Error("load persistent replay ledger", "path", *replayLedgerPath, "error", err)
		os.Exit(1)
	}
	trust := trustConfig{gpu: gpu,
		enabled:          *workerTrustValidation,
		namespace:        *trustAnchorNamespace,
		cmName:           *trustAnchorConfigMapName,
		cmKey:            *trustAnchorConfigMapKey,
		agentImageDigest: *agentImageDigest,
		ledger:           ledger,
		pinPath:          *trustAnchorPinPath,
	}
	logger.Info("Task 11: worker-side D->P trust validation", "enabled", trust.enabled)
	if gpu != nil {
		go expireGPU(ctx, logger, tracker, bpfAgent)
	}
	var changes workqueue.Interface
	var updates <-chan types.NamespacedName
	if updateWatch {
		changes = workqueue.New()
		defer changes.ShutDown()
		updates = policyUpdates(ctx, changes)
	}
	go pollLoop(ctx, logger, k8sClient, bpfAgent, tracker, acc, *nodeName, *pollInterval, mode, trust, updates)
	if watchClient != nil {
		go watchPolicyLoop(ctx, logger, watchClient, tracker, bpfAgent, *watchRevocation, changes)
	}
	if *benchmarkModeEnabled && mode != lsmdetect.ModeEnforce {
		// Soft skip, not fatal: this flag is set cluster-wide on the
		// DaemonSet (so it also reaches the control-plane node, which this
		// campaign deliberately keeps in audit mode as a within-cluster
		// comparison point) — the benchmark control loop is meaningless
		// without BPF-LSM attached, but a node it doesn't apply to must not
		// crash-loop the whole agent over an opt-in benchmark flag.
		logger.Warn("benchmark-mode-enabled set but this node is in audit mode (BPF-LSM inactive) -- skipping the benchmark control loop here", "mode", mode)
	} else if *benchmarkModeEnabled {
		logger.Warn("BENCHMARK-ONLY control loop enabled -- do not set this flag on a production deployment", "controlDir", *benchmarkControlDir)
		go benchmarkControlLoop(ctx, logger, bpfAgent, *benchmarkControlDir)
	}
	go firstObservationLoop(ctx, logger, k8sClient, tracker, acc)
	evidenceLoop(ctx, logger, k8sClient, tracker, acc, bpfAgent, signingKey, *agentImageDigest, *nodeName, *evidenceNamespace, *evidenceInterval, mode, monitorEpoch, digest)
}

// runBenchmarkCommandClient is BENCHMARK-ONLY, see main()'s doc comment on
// the "bench-cmd" subcommand. Writes args (joined with spaces) to the
// running agent process's control dir and blocks for its ack, printing it to
// stdout. Returns 0 if the ack is exactly "OK", 1 otherwise (including
// timeout) -- so the caller (the benchmark orchestration's `kubectl exec`)
// can check both this process's exit code and stdout.
func runBenchmarkCommandClient(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: agent bench-cmd <command...>")
		return 1
	}
	controlDir := envOrDefault("BENCHMARK_CONTROL_DIR", "/tmp/benchctl")
	cmdPath := filepath.Join(controlDir, "cmd")
	ackPath := filepath.Join(controlDir, "ack")
	cmdTmpPath := cmdPath + ".client-tmp"

	_ = os.Remove(ackPath)
	if err := os.WriteFile(cmdTmpPath, []byte(strings.Join(args, " ")), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write command: %v\n", err)
		return 1
	}
	if err := os.Rename(cmdTmpPath, cmdPath); err != nil {
		fmt.Fprintf(os.Stderr, "rename command into place: %v\n", err)
		return 1
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(ackPath)
		if err == nil {
			_ = os.Remove(ackPath)
			fmt.Println(strings.TrimSpace(string(data)))
			if strings.TrimSpace(string(data)) == "OK" {
				return 0
			}
			return 1
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "timeout waiting for ack (is --benchmark-mode-enabled set on this node's agent?)")
	return 1
}

// benchmarkControlLoop is BENCHMARK-ONLY (see common.h's BENCH_MODE_* doc
// comment and artifacts/bpf_lsm_enforcement_overhead/). Only ever runs when
// --benchmark-mode-enabled is explicitly set (never in production). Polls
// controlDir/cmd for a one-line command written by the benchmark
// orchestration script -- via `kubectl exec` into this agent's own pod,
// never a network listener -- and executes it against the already-running
// bpfAgent, writing the result to controlDir/ack. Supported commands:
//
//	detach <exec|file|connect>
//	reattach <exec|file|connect>
//	setmode <cgroupID> <0|1|2>
func benchmarkControlLoop(ctx context.Context, logger *slog.Logger, bpfAgent *loader.Agent, controlDir string) {
	if err := os.MkdirAll(controlDir, 0o755); err != nil {
		logger.Error("benchmark control: create control dir", "error", err)
		return
	}
	cmdPath := filepath.Join(controlDir, "cmd")
	ackPath := filepath.Join(controlDir, "ack")
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			data, err := os.ReadFile(cmdPath)
			if err != nil {
				continue // no command pending
			}
			if err := os.Remove(cmdPath); err != nil {
				continue // lost the race to another tick; it will handle this read
			}
			result := executeBenchmarkCommand(bpfAgent, strings.TrimSpace(string(data)))
			// Write-then-rename: the orchestration polls for ackPath to
			// exist, so a partially-written file must never be visible
			// under that name.
			if err := os.WriteFile(ackPath+".tmp", []byte(result), 0o644); err != nil {
				logger.Error("benchmark control: write ack", "error", err)
				continue
			}
			if err := os.Rename(ackPath+".tmp", ackPath); err != nil {
				logger.Error("benchmark control: rename ack", "error", err)
			}
		}
	}
}

func executeBenchmarkCommand(bpfAgent *loader.Agent, cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "ERROR: empty command"
	}
	switch fields[0] {
	case "detach":
		if len(fields) != 2 {
			return "ERROR: usage: detach <exec|file|connect>"
		}
		if err := bpfAgent.DetachHook(fields[1]); err != nil {
			return "ERROR: " + err.Error()
		}
		return "OK"
	case "reattach":
		if len(fields) != 2 {
			return "ERROR: usage: reattach <exec|file|connect>"
		}
		if err := bpfAgent.ReattachHook(fields[1]); err != nil {
			return "ERROR: " + err.Error()
		}
		return "OK"
	case "setmode":
		if len(fields) != 3 {
			return "ERROR: usage: setmode <cgroupID> <0|1|2>"
		}
		cgroupID, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return "ERROR: invalid cgroup ID: " + err.Error()
		}
		mode, err := strconv.ParseUint(fields[2], 10, 8)
		if err != nil {
			return "ERROR: invalid mode: " + err.Error()
		}
		if err := bpfAgent.SetBenchmarkMode(cgroupID, uint8(mode)); err != nil {
			return "ERROR: " + err.Error()
		}
		return "OK"
	default:
		return "ERROR: unknown command " + fields[0]
	}
}

// newMonitorEpoch generates a fresh identifier for this agent process's
// lifetime (Task 05, B3, Q5). A change in MonitorEpoch between two evidence
// objects for the same pod reveals an agent restart -- a verifier-checkable
// monitor-liveness signal, not a decorative field (experiment protocol: "the
// verifier must actually evaluate them").
func newMonitorEpoch() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is not a recoverable condition on any
		// supported platform; fall back to a coarse but still-unique-enough
		// (process-start-time) value rather than panicking.
		return fmt.Sprintf("epoch-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// hookSetDigest identifies the configured program set for this monitor epoch.
// It is not a continuous liveness check of individual links.
func hookSetDigest(mode lsmdetect.Mode, bpfLockEnabled bool) string {
	progs := loader.ActivePrograms(mode, bpfLockEnabled)
	sum := sha256.Sum256([]byte(fmt.Sprintf("mode=%s;progs=%s", mode, strings.Join(progs, ","))))
	return hex.EncodeToString(sum[:])
}

func envOrDefault(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// podTracker remembers which cgroup ID corresponds to which
// (policy namespace/name, pod UID) so the evidence loop and revocation logic
// share the same view the poll loop built.
type podTracker struct {
	gpuPending map[uint64]gpuCandidate
	resolver   *cgroupmap.Resolver

	mu      sync.Mutex
	tracked map[types.NamespacedName]trackedPod // policy NamespacedName -> pod info
}

type trackedPod struct {
	gpuExpiry time.Time // UTC expiry of the current application-only grant

	authorizationUnknown bool
	podUID               string
	targetRef            types.NamespacedName // the actual pod's name/namespace — not assumed to equal the policy's own key
	cgroupIDs            []uint64             // one per container in the pod — see cgroupmap's package doc
	// Separate from live IDs so failed cleanup never enters evidence or readiness.
	pendingCleanup        []uint64
	policyUID             types.UID
	lastAppliedGeneration int64 // last RuntimeSecurityPolicy.Generation successfully applied — see the "applied policy" log line
	decisionID            string
	decisionHash          string
	policyHash            string
	policyGeneration      int64
	evidenceSequence      int64
	lastEvidenceDigest    string
	// revokedAt is set once, the first time this pod's policy disappears
	// (deleted, or superseded). The pod stays tracked — and its evidence
	// keeps being emitted — after this point specifically so the
	// "persistence of access after revocation" scenario is observable: a
	// revoked pod's cgroup_configs entry is flipped to deny-by-default (see
	// loader.RevokeCgroup's doc comment on why it updates rather than
	// deletes the entry), and continuing to report its evidence lets that
	// show up as execDenied/etc. actually increasing post-revocation,
	// instead of the evidence object silently freezing at the moment of
	// revocation — which was tried first and made it impossible to tell
	// whether denial-after-revocation was really happening or the object had
	// just stopped being updated. Only once the underlying Pod is actually
	// gone does the tracker finally forget this entry (see reconcileOnce).
	revokedAt *time.Time
	// lastAuthSync is set every poll cycle in which this pod's policy was
	// confirmed still present/live (Task 06/C4-C5), and simply stops being
	// updated once revokedAt is set -- it is never reset backward, so it
	// always reflects "the last time this agent process itself confirmed
	// this decision was still authorized," which is the honest bound on
	// how current an "authorized" claim can be (the agent cannot know
	// about a revocation more recent than its own last successful poll).
	lastAuthSync time.Time
}

func newPodTracker(cgroupRoot string) *podTracker {
	return &podTracker{resolver: cgroupmap.NewResolver(cgroupRoot), tracked: make(map[types.NamespacedName]trackedPod)}
}

// trustConfig bundles Task 11's worker-side D->P validation settings.
// Threaded through pollLoop/reconcileOnce as one value rather than four
// more positional parameters.
type trustConfig struct {
	gpu                      *gpuSource
	enabled                  bool
	namespace, cmName, cmKey string
	agentImageDigest         string
	ledger                   *trustverify.ReplayLedger
	pinPath                  string // Task 12 follow-up: TOFU trust-anchor pin file path
}

func pollLoop(ctx context.Context, logger *slog.Logger, c client.Client, bpfAgent policyWriter,
	tracker *podTracker, acc *accumulator, nodeName string, interval time.Duration, mode lsmdetect.Mode, trust trustConfig,
	updates <-chan types.NamespacedName) {
	// Keep one writer for all grants. A queued key is a request to read
	// current state, not permission to replay an intermediate generation.
	full := func() {
		reconcilePolicies(ctx, logger, c, bpfAgent, tracker, acc, nodeName, mode, trust, updates, nil)
	}
	full()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			full()
		case key := <-updates:
			reconcilePolicies(ctx, logger, c, bpfAgent, tracker, acc, nodeName, mode, trust, nil, &key)
		}
	}
}

type policyWriter interface {
	ApplyPlan(*policy.Plan) error
	RevokeCgroup(uint64) (loader.Invalidation, error)
}

// Invalidate every leaf even when one map operation fails. Each timestamp
// brackets just one config write. Cleanup failures are reported separately.
func invalidate(logger *slog.Logger, writer policyWriter, key types.NamespacedName, ids []uint64, via string) bool {
	ok := true
	for _, id := range ids {
		inv, err := writer.RevokeCgroup(id)
		if inv.Applied {
			logger.Info("cgroup invalidation", "policy", key, "cgroupID", id, "via", via,
				"clock", "CLOCK_MONOTONIC", "before_ns", inv.BeforeNS, "after_ns", inv.AfterNS, "clean", err == nil)
		}
		if err != nil {
			logger.Error("revoke cgroup", "policy", key, "cgroupID", id, "via", via, "config_denied", inv.Applied || inv.AlreadyDenied, "error", err)
			ok = false
		}
	}
	return ok
}

// cleanupIDs excludes IDs reclaimed by another Pod. A retired leaf normally
// has no reverse mapping because Track has already refreshed the resolver.
func (tracker *podTracker) cleanupIDs(info trackedPod, keep []uint64) []uint64 {
	var ids []uint64
	for _, candidates := range [][]uint64{info.pendingCleanup, info.cgroupIDs} {
		for _, id := range candidates {
			if slices.Contains(keep, id) {
				continue
			}
			if uid, ok := tracker.resolver.PodUIDFor(id); ok && uid != info.podUID {
				continue
			}
			ids = append(ids, id)
		}
	}
	return ids
}

// Retire removed leaves before granting the new set. Keep only the failures
// for retry, even if the next event is deletion rather than another refresh.
// Caller holds tracker.mu to serialize the transition with watch revocation.
func (tracker *podTracker) retireLeavesLocked(logger *slog.Logger, writer policyWriter, key types.NamespacedName, prev trackedPod, current []uint64, acc *accumulator) []uint64 {
	if len(prev.pendingCleanup) == 0 && slices.Equal(prev.cgroupIDs, current) {
		return nil
	}
	retired := tracker.cleanupIDs(prev, current)
	var pending []uint64
	for _, id := range retired {
		if !invalidate(logger, writer, key, []uint64{id}, "leaf-removed") {
			pending = append(pending, id)
		}
	}
	acc.forgetAll(retired)
	return pending
}

// revokeTrackedPolicy applies the revoke-by-default cgroup update and sets
// revokedAt for a tracked policy key, acquiring tracker.mu itself. Used by
// watchPolicyLoop, which does not otherwise hold the lock.
func revokeTrackedPolicy(logger *slog.Logger, tracker *podTracker, bpfAgent policyWriter, key types.NamespacedName, via string) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	revokeTrackedPolicyLocked(logger, tracker, bpfAgent, key, via)
}

// revokeTrackedPolicyLocked is the same operation for callers that already
// hold tracker.mu (reconcileOnce's cleanup loop iterates tracker.tracked
// under the lock and cannot re-acquire it via revokeTrackedPolicy without
// deadlocking). Shared between the poll-based cleanup path and the
// watch-based path (Task 06/C2) so the two mechanisms cannot diverge in
// what "revoked" actually does -- only in how quickly they notice. A no-op
// if the key isn't tracked or was already revoked by whichever path got
// there first.
func revokeTrackedPolicyLocked(logger *slog.Logger, tracker *podTracker, bpfAgent policyWriter, key types.NamespacedName, via string) {
	info, tracked := tracker.tracked[key]
	if !tracked || info.revokedAt != nil {
		return
	}
	ids := tracker.cleanupIDs(info, nil)
	if !invalidate(logger, bpfAgent, key, ids, via) {
		info.authorizationUnknown = true
		tracker.tracked[key] = info
		return
	}
	info.pendingCleanup = nil
	info.authorizationUnknown = false
	now := time.Now().UTC()
	info.revokedAt = &now
	tracker.tracked[key] = info
	logger.Info("revoked access", "policy", key, "cgroupIDs", ids, "via", via)
}

func reconcileOnce(ctx context.Context, logger *slog.Logger, c client.Client, bpfAgent policyWriter,
	tracker *podTracker, acc *accumulator, nodeName string, mode lsmdetect.Mode, trust trustConfig) {
	reconcilePolicies(ctx, logger, c, bpfAgent, tracker, acc, nodeName, mode, trust, nil, nil)
}

// A targeted refresh re-reads one live policy, its Pod, the pinned trust
// anchor and the signed decision. Only a full list may infer other deletions.
func reconcilePolicies(ctx context.Context, logger *slog.Logger, c client.Client, bpfAgent policyWriter,
	tracker *podTracker, acc *accumulator, nodeName string, mode lsmdetect.Mode, trust trustConfig,
	updates <-chan types.NamespacedName, only *types.NamespacedName) {
	var policies aiopsv1alpha1.RuntimeSecurityPolicyList
	if only != nil {
		var p aiopsv1alpha1.RuntimeSecurityPolicy
		if err := c.Get(ctx, *only, &p); err != nil {
			if apierrors.IsNotFound(err) {
				revokeTrackedPolicy(logger, tracker, bpfAgent, *only, "watch-refresh")
			} else {
				logger.Error("read changed policy", "policy", *only, "error", err)
			}
			return
		}
		policies.Items = []aiopsv1alpha1.RuntimeSecurityPolicy{p}
	} else if err := c.List(ctx, &policies); err != nil {
		logger.Error("list RuntimeSecurityPolicy", "error", err)
		return
	}

	// Task 11: loaded fresh each cycle (not cached for the agent's whole
	// lifetime) so a transient trust-anchor-ConfigMap unavailability at
	// startup does not permanently disable validation -- cheap relative
	// to the rest of this cycle's API calls. A nil key (load failed) is
	// passed through deliberately: trustverify.Verify treats a nil key as
	// an immediate, explicit verification failure (VerifyForPod's own
	// "public key is nil" check), so every policy safely falls back to
	// deny-all rather than the agent silently skipping validation.
	var trustAnchorPub ed25519.PublicKey
	if trust.enabled {
		var err error
		trustAnchorPub, err = trustverify.LoadTrustAnchorTOFU(ctx, c, trust.namespace, trust.cmName, trust.cmKey, trust.pinPath)
		if err != nil {
			logger.Error("Task 11/12: load trust anchor public key (all policies will fail worker-side validation this cycle) -- if this is a TOFU pin mismatch, see the error for the exact pinned-vs-observed keys and the re-arm instructions", "error", err)
		}
	}

	seen := map[types.NamespacedName]bool{}
	for i := range policies.Items {
		// Service at most one update between entries. A newer point read
		// owns its key for this sweep, including its revocation handling.
		// Never reapply the list snapshot or purge a newly added key.
		select {
		case <-ctx.Done():
			return
		case changed := <-updates:
			reconcilePolicies(ctx, logger, c, bpfAgent, tracker, acc, nodeName, mode, trust, nil, &changed)
			seen[changed] = true
		default:
		}
		p := &policies.Items[i]
		key := client.ObjectKeyFromObject(p)
		if seen[key] {
			continue
		}

		var pod corev1.Pod
		if err := c.Get(ctx, types.NamespacedName{Name: p.Spec.TargetRef.Name, Namespace: p.Spec.TargetRef.Namespace}, &pod); err != nil {
			continue // target pod not found/not yet scheduled — nothing to do this cycle
		}
		if pod.Spec.NodeName != nodeName || pod.UID == "" {
			continue // not our node
		}
		if p.Spec.Binding.PodUID != "" && string(pod.UID) != p.Spec.Binding.PodUID {
			// The live pod occupying this Name+Namespace is not the pod the
			// signed decision was actually minted for (e.g. the original pod
			// was deleted and a new one recreated with the same name). Treat
			// exactly like "target pod not found": do not track, do not
			// apply, do not mark EnforcementReady. A fresh decision (with
			// the new pod's real UID) must be minted and re-verified before
			// enforcement resumes -- see H100-E04/E09 finding.
			logger.Warn("pod UID mismatch: live pod does not match the decision's signed pod UID, refusing to bind",
				"policy", key, "livePodUID", pod.UID, "decisionPodUID", p.Spec.Binding.PodUID)
			continue
		}

		tracker.mu.Lock()
		_, hadPreviousForDelay := tracker.tracked[key]
		tracker.mu.Unlock()
		if !hadPreviousForDelay {
			// Task 04-A2 test-harness hook: an opt-in, per-pod annotation lets
			// the experiment harness artificially delay this pod's FIRST
			// policy application (and thus t_p) to test whether Δ_PR >= 0
			// still holds when the race is intentionally tightened. Zero
			// effect on any pod without the annotation -- production
			// behavior is unchanged. Only applied once, on first sight of
			// this pod, not on every poll cycle.
			if delayStr, ok := pod.Annotations[injectReadyDelayAnnotation]; ok {
				if delayMs, err := strconv.Atoi(delayStr); err == nil && delayMs > 0 {
					logger.Info("test harness: injecting artificial policy-readiness delay",
						"policy", key, "delayMs", delayMs)
					time.Sleep(time.Duration(delayMs) * time.Millisecond)
				}
			}
		}

		cgroupIDs, err := tracker.resolver.Track(string(pod.UID))
		if err != nil {
			logger.Warn("resolve cgroup for pod", "pod", key, "podUID", pod.UID, "error", err)
			continue
		}

		var result trustverify.Result
		if trust.enabled {
			result = trustverify.Verify(ctx, c, trustAnchorPub, trust.ledger, p, string(pod.UID), nodeName, trust.agentImageDigest)
		} else {
			// Explicit legacy comparison mode only.
			result = trustverify.Result{Trusted: true, DecisionID: p.Spec.Binding.DecisionID,
				DecisionHash: p.Spec.Derivation.DecisionHash, PolicyHash: p.Spec.Derivation.PolicyHash}
		}
		tracker.mu.Lock()
		if trust.gpu != nil && pod.Spec.RuntimeClassName != nil && *pod.Spec.RuntimeClassName == "nvidia" {
			tracker.rememberGPU(&pod, cgroupIDs)
		}
		prev, hadPrevious := tracker.tracked[key]
		var pending []uint64
		if hadPrevious {
			pending = tracker.retireLeavesLocked(logger, bpfAgent, key, prev, cgroupIDs, acc)
			if prev.podUID != string(pod.UID) {
				tracker.resolver.Untrack(prev.podUID)
			}
		}
		if len(pending) > 0 {
			// No fresh grant or signed revocation until every retired ID is clean.
			result.Trusted, result.Revoked, result.Reason = false, false, "retired cgroup cleanup incomplete"
		} else if result.Trusted && (pod.DeletionTimestamp != nil || p.DeletionTimestamp != nil) {
			result.Trusted, result.Reason = false, "target or policy terminating"
		}
		var gpuExpiry time.Time
		// Status is an observation only. Never accept prior status as authorization.
		originalStatus := p.Status.DeepCopy()
		priorAttestation := p.Status.Attestation
		p.Status.Attestation = nil
		clean := len(pending) == 0
		if !result.Trusted {
			via := "rejected"
			if result.Revoked {
				via = "status"
			}
			logger.Warn("policy denied", "policy", key, "podUID", pod.UID, "generation", p.Generation, "reason", result.Reason)
			if !invalidate(logger, bpfAgent, key, cgroupIDs, via) {
				// Incomplete invalidation cannot substantiate signed revocation.
				clean = false
				result.Revoked = false
			}
		} else if policy.RequiresGPUAssignment(p) || (trust.gpu != nil && pod.Spec.RuntimeClassName != nil && *pod.Spec.RuntimeClassName == "nvidia") {
			id, applyErr := trust.gpu.apply(bpfAgent, p, result, &pod, cgroupIDs, prev, trustAnchorPub, &gpuExpiry)
			if applyErr != nil {
				logger.Error("GPU plan denied", "policy", key, "error", applyErr)
				clean = invalidate(logger, bpfAgent, key, cgroupIDs, "gpu-apply-error")
				result.Trusted = false
				if a := p.Status.Attestation; clean && a != nil && !a.Allowed && trust.gpu != nil &&
					(priorAttestation == nil || *a != *priorAttestation) {
					if err := trust.gpu.signDenial(a, nodeName); err != nil {
						logger.Error("GPU denial receipt unavailable", "policy", key, "error", err)
					}
				}
			} else {
				// Publish readiness and collect T for the verified application leaf only.
				cgroupIDs = []uint64{id}
			}
		} else {
			enforcementMode := uint8(0)
			if p.Spec.EnforcementMode == "enforce" {
				enforcementMode = 1
			}
			failed := false
			for _, id := range cgroupIDs {
				plan, skipped, err := policy.BuildPlan(id, p, enforcementMode)
				if err == nil {
					for _, rule := range skipped {
						logger.Warn("policy rule not enforced/audited (documented limitation)", "policy", key, "field", rule.Policy, "cidr", rule.CIDR, "reason", rule.Reason)
					}
					if enforcementMode == 1 && len(skipped) > 0 {
						err = errors.New("incomplete enforcement plan")
					} else {
						plan.LeafPath = tracker.resolver.LeafPath(id)
						err = bpfAgent.ApplyPlan(plan)
					}
				}
				if err != nil {
					logger.Error("apply policy plan", "policy", key, "cgroupID", id, "error", err)
					failed = true
					break
				}
			}
			if failed {
				clean = invalidate(logger, bpfAgent, key, cgroupIDs, "apply-error")
				result.Trusted = false
			}
		}

		if !hadPrevious || !slices.Equal(prev.cgroupIDs, cgroupIDs) || prev.policyUID != p.UID || prev.lastAppliedGeneration != p.Generation || prev.podUID != string(pod.UID) || result.Trusted != (prev.revokedAt == nil && !prev.authorizationUnknown) {
			// Logged once per policy generation (not every poll cycle) so
			// Phase 6's propagation-time measurement can diff this
			// timestamp against the policy's own creation/update time —
			// see experiments/metrics/measure_propagation.sh.
			if result.Trusted {
				logger.Info("applied policy", "policy", key, "generation", p.Generation, "cgroupIDs", cgroupIDs)
			}
			// A genuinely new generation just became enforcement-ready for
			// these cgroups: forget any first-observed-event timestamp from
			// a prior generation so the next real eBPF event correctly
			// becomes THIS generation's t_c, not a stale carry-over (mirrors
			// markPolicyEnforcementReady's own FirstObservedOperationMonotonicNs
			// reset on the CRD Status side).
			acc.resetFirstEvent(cgroupIDs)
		}
		next := trackedPod{
			gpuExpiry:             gpuExpiry,
			policyUID:             p.UID,
			lastAppliedGeneration: p.Generation,
			podUID:                string(pod.UID),
			targetRef:             types.NamespacedName{Name: p.Spec.TargetRef.Name, Namespace: p.Spec.TargetRef.Namespace},
			cgroupIDs:             cgroupIDs,
			pendingCleanup:        pending,
			decisionID:            result.DecisionID,
			decisionHash:          result.DecisionHash,
			policyHash:            result.PolicyHash,
			policyGeneration:      p.Generation,
			authorizationUnknown:  !result.Trusted && !result.Revoked,
		}
		samePod := hadPrevious && prev.podUID == next.podUID
		if samePod {
			next.evidenceSequence = prev.evidenceSequence
			next.lastEvidenceDigest = prev.lastEvidenceDigest
			next.lastAuthSync = prev.lastAuthSync
			// No fresh authenticated binding on a failed lookup or bad signature.
			// Retain the last verified identity for this same Pod only.
			if !result.Trusted && result.DecisionID == "" {
				next.decisionID, next.decisionHash, next.policyHash = prev.decisionID, prev.decisionHash, prev.policyHash
			}
			// Preserve the original time while denial remains established.
			// Incomplete retirement requires an unknown verdict until retry.
			if !result.Trusted && clean {
				next.revokedAt = prev.revokedAt
			}
		}
		now := time.Now().UTC()
		if result.Trusted {
			next.lastAuthSync = now
		}
		if result.Revoked && next.revokedAt == nil {
			next.revokedAt = &now
		}
		tracker.tracked[key] = next
		tracker.mu.Unlock()
		seen[key] = true
		// A status conflict cannot undo an already applied kernel decision.
		if result.Trusted {
			err = markPolicyEnforcementReady(ctx, c, p, &pod, nodeName, cgroupIDs, mode, originalStatus)
		} else {
			changed := (priorAttestation == nil) != (p.Status.Attestation == nil) ||
				(priorAttestation != nil && p.Status.Attestation != nil && *priorAttestation != *p.Status.Attestation)
			err = clearPolicyReadiness(ctx, c, p, &pod, changed)
		}
		if err != nil {
			logger.Error("update enforcement readiness", "policy", key, "error", err)
		}
	}

	if only != nil {
		if !seen[*only] {
			revokeTrackedPolicy(logger, tracker, bpfAgent, *only, "watch-refresh")
		}
		return
	}

	// Revoke any previously tracked policy that has disappeared (deleted, or
	// its target pod is gone) — the "persistence of access after
	// revocation" attack scenario (Phase 5) is exactly this path.
	tracker.mu.Lock()
	for key, info := range tracker.tracked {
		if seen[key] {
			continue
		}

		if info.revokedAt == nil {
			// First cycle where this policy is gone: flip the cgroup(s) to
			// deny-by-default. Deliberately does NOT untrack or clear
			// accumulated counters — see trackedPod.revokedAt's doc comment.
			// Shared with the watch-based path (Task 06/C2) via
			// revokeTrackedPolicyLocked so both mechanisms apply the exact
			// same revocation action; the lock is already held by this
			// loop, so the *Locked variant is required here.
			revokeTrackedPolicyLocked(logger, tracker, bpfAgent, key, "poll")
			continue
		}

		// Already revoked in a prior cycle: only stop tracking once the
		// underlying pod is actually gone too, so evidence keeps reflecting
		// (denied) activity for as long as the pod itself still runs. Must
		// compare by UID, not just Name+Namespace: if the original pod was
		// deleted and a new, different pod was recreated at the same
		// Name+Namespace, that new pod is not the one this tracked entry
		// belongs to and must not keep this entry alive (see H100-E04/E09
		// finding — this mirrors the same live-pod-UID check added above).
		var pod corev1.Pod
		if err := c.Get(ctx, info.targetRef, &pod); err == nil && string(pod.UID) == info.podUID {
			continue // pod still exists (e.g. RuntimeSecurityPolicy deleted independently) — keep reporting
		}
		acc.forgetAll(tracker.cleanupIDs(info, nil))
		tracker.resolver.Untrack(info.podUID)
		delete(tracker.tracked, key)
		logger.Info("forgot revoked pod (target pod gone)", "policy", key)
	}
	if trust.gpu != nil {
		if writer, ok := bpfAgent.(denyRetirer); ok {
			tracker.sweepGPU(ctx, logger, c, writer, func() (map[uint64]bool, error) { return hostInventory(trust.gpu.root) })
		}
	}
	tracker.mu.Unlock()
}

func clearPolicyReadiness(ctx context.Context, c client.Client, p *aiopsv1alpha1.RuntimeSecurityPolicy, pod *corev1.Pod, attestationChanged bool) error {
	// Drop only this policy's own annotations. Conflicts retry on the next poll.
	var podErr, policyErr error
	if pod.Annotations[enforcementPolicyAnnotation] == p.Namespace+"/"+p.Name {
		delete(pod.Annotations, enforcementPolicyAnnotation)
		delete(pod.Annotations, enforcementReadyAnnotation)
		podErr = c.Update(ctx, pod)
	}
	status := &p.Status
	changed := meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: enforcementReadyConditionType, Status: metav1.ConditionFalse,
		Reason: "PolicyNotApplied", Message: "No verified grant is active for this generation", ObservedGeneration: p.Generation,
	})
	if attestationChanged || changed || status.EnforcementReadyAt != nil || status.AppliedPolicyGeneration != 0 || len(status.AppliedCgroupIDs) > 0 {
		status.EnforcementReadyAt = nil
		status.EnforcementReadyMonotonicNs = nil
		status.FirstObservedOperationMonotonicNs = nil
		status.AppliedPolicyGeneration = 0
		status.AppliedNodeName = ""
		status.AppliedCgroupIDs = nil
		policyErr = c.Status().Update(ctx, p)
	}
	return errors.Join(podErr, policyErr)
}

func markPolicyEnforcementReady(ctx context.Context, c client.Client, p *aiopsv1alpha1.RuntimeSecurityPolicy,
	pod *corev1.Pod, nodeName string, cgroupIDs []uint64, mode lsmdetect.Mode, originalStatus *aiopsv1alpha1.RuntimeSecurityPolicyStatus) error {
	readyAt := metav1.Now()
	monotonicNs := monotonicRawNs()
	appliedCgroups := make([]string, 0, len(cgroupIDs))
	for _, cgroupID := range cgroupIDs {
		appliedCgroups = append(appliedCgroups, strconv.FormatUint(cgroupID, 10))
	}
	freshGeneration := true
	if p.Status.EnforcementReadyAt != nil && p.Status.AppliedPolicyGeneration == p.Generation &&
		p.Status.AppliedNodeName == nodeName && slices.Equal(p.Status.AppliedCgroupIDs, appliedCgroups) {
		if condition := meta.FindStatusCondition(p.Status.Conditions, enforcementReadyConditionType); condition != nil &&
			condition.Status == metav1.ConditionTrue &&
			condition.ObservedGeneration == p.Generation {
			readyAt = *p.Status.EnforcementReadyAt
			freshGeneration = false
			if p.Status.EnforcementReadyMonotonicNs != nil {
				monotonicNs = *p.Status.EnforcementReadyMonotonicNs
			}
		}
	}
	evidenceMode := aiopsv1alpha1.EvidenceModeSimulated
	if mode == lsmdetect.ModeEnforce {
		evidenceMode = aiopsv1alpha1.EvidenceModeReal
	}

	p.Status.EnforcementReadyAt = &readyAt
	p.Status.EnforcementReadyMonotonicNs = &monotonicNs
	if freshGeneration {
		// A new policy generation just became ready: any previously recorded
		// t_c (FirstObservedOperationMonotonicNs) belongs to the PRIOR
		// generation and must not be attributed to this one -- see that
		// field's doc comment. The accumulator's own first-seen tracking for
		// these cgroups is reset by the caller (reconcileOnce) at the same
		// transition.
		p.Status.FirstObservedOperationMonotonicNs = nil
	}
	p.Status.AppliedPolicyGeneration = p.Generation
	p.Status.AppliedNodeName = nodeName
	p.Status.AppliedCgroupIDs = appliedCgroups
	p.Status.EvidenceMode = evidenceMode
	meta.SetStatusCondition(&p.Status.Conditions, metav1.Condition{
		Type:               enforcementReadyConditionType,
		Status:             metav1.ConditionTrue,
		Reason:             enforcementReadyReason,
		Message:            fmt.Sprintf("policy generation %d applied to %d cgroup(s) on node %s", p.Generation, len(cgroupIDs), nodeName),
		ObservedGeneration: p.Generation,
		LastTransitionTime: readyAt,
	})
	if !equality.Semantic.DeepEqual(originalStatus, &p.Status) {
		// A status writer may have acknowledged the same generation while
		// the kernel plan was being installed. Retry only that specific race.
		candidate := p.DeepCopy()
		err := c.Status().Update(ctx, candidate)
		if apierrors.IsConflict(err) && freshGeneration && p.Status.Attestation == nil && originalStatus.Attestation == nil {
			current := &aiopsv1alpha1.RuntimeSecurityPolicy{}
			if readErr := c.Get(ctx, client.ObjectKeyFromObject(p), current); readErr != nil {
				return readErr
			}
			if current.UID == p.UID && current.Generation == p.Generation && current.DeletionTimestamp == nil &&
				equality.Semantic.DeepEqual(current.Spec, p.Spec) && current.Status.Attestation == nil &&
				current.Status.ObservedGeneration == p.Generation && current.Status.Decision == "active" &&
				current.Status.VerificationStatus == aiopsv1alpha1.VerificationStatusVerified &&
				current.Status.AppliedPolicyGeneration < p.Generation {
				current.Status.EnforcementReadyAt = p.Status.EnforcementReadyAt
				current.Status.EnforcementReadyMonotonicNs = p.Status.EnforcementReadyMonotonicNs
				current.Status.FirstObservedOperationMonotonicNs = nil
				current.Status.AppliedPolicyGeneration = p.Generation
				current.Status.AppliedNodeName = nodeName
				current.Status.AppliedCgroupIDs = appliedCgroups
				current.Status.EvidenceMode = evidenceMode
				meta.SetStatusCondition(&current.Status.Conditions, *meta.FindStatusCondition(p.Status.Conditions, enforcementReadyConditionType))
				candidate = current
				err = c.Status().Update(ctx, candidate)
			}
		}
		if err != nil {
			return fmt.Errorf("update RuntimeSecurityPolicy enforcement status: %w", err)
		}
		*p = *candidate
	}

	// metav1.Time loses fractional seconds over the wire. Retain the
	// original precise annotation when an unchanged policy is refreshed.
	policyName := p.Namespace + "/" + p.Name
	if !freshGeneration && pod.Annotations[enforcementPolicyAnnotation] == policyName {
		t, err := time.Parse(time.RFC3339Nano, pod.Annotations[enforcementReadyAnnotation])
		if err == nil && t.Unix() == readyAt.Unix() {
			return nil
		}
	}
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	pod.Annotations[enforcementReadyAnnotation] = readyAt.UTC().Format(time.RFC3339Nano)
	pod.Annotations[enforcementPolicyAnnotation] = policyName
	if err := c.Update(ctx, pod); err != nil {
		return fmt.Errorf("annotate target pod enforcement readiness: %w", err)
	}
	return nil
}

// firstObservationLoop drains accumulator.firstObserved and writes t_c
// (FirstObservedOperationMonotonicNs) to the owning RuntimeSecurityPolicy's
// Status promptly -- independently of the 30s evidence-emission interval,
// since temporal-closure measurements need sub-second attribution of the
// first externally observed critical operation.
func firstObservationLoop(ctx context.Context, logger *slog.Logger, c client.Client, tracker *podTracker, acc *accumulator) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs := <-acc.firstObserved:
			recordFirstObservedOperation(ctx, logger, c, tracker, acc, obs)
		}
	}
}

func recordFirstObservedOperation(ctx context.Context, logger *slog.Logger, c client.Client, tracker *podTracker, acc *accumulator, obs firstObservation) {
	// A notification can wait behind a status update. Capture its owner
	// only if the cgroup still holds the exact original first event.
	tracker.mu.Lock()
	var policyKey types.NamespacedName
	var owner trackedPod
	for key, info := range tracker.tracked {
		if slices.Contains(info.cgroupIDs, obs.cgroupID) {
			policyKey, owner = key, info
			break
		}
	}
	acc.mu.Lock()
	ts, found := acc.firstSeenNs[obs.cgroupID]
	acc.mu.Unlock()
	tracker.mu.Unlock()
	if !found || ts != obs.timestampNs || policyKey.Name == "" || owner.authorizationUnknown || owner.revokedAt != nil {
		return
	}

	ns := int64(obs.timestampNs)
	// Readiness is written just after the kernel transition. Give that
	// concurrent writer the normal conflict retry window, but never
	// transfer an observation to another policy UID or generation.
	waitForReady := errors.New("waiting for current generation readiness")
	if err := retry.OnError(retry.DefaultRetry, func(err error) bool {
		return apierrors.IsConflict(err) || errors.Is(err, waitForReady)
	}, func() error {
		var policy aiopsv1alpha1.RuntimeSecurityPolicy
		if err := c.Get(ctx, policyKey, &policy); err != nil {
			return client.IgnoreNotFound(err)
		}
		if policy.UID != owner.policyUID || policy.Generation != owner.policyGeneration || policy.DeletionTimestamp != nil {
			return nil
		}
		cond := meta.FindStatusCondition(policy.Status.Conditions, enforcementReadyConditionType)
		if cond == nil || cond.Status != metav1.ConditionTrue || cond.ObservedGeneration != policy.Generation ||
			policy.Status.AppliedPolicyGeneration != policy.Generation {
			return waitForReady
		}
		if policy.Status.FirstObservedOperationMonotonicNs != nil {
			// Already recorded for the current generation -- t_c is defined
			// as the FIRST observed operation, so a later event must never
			// overwrite it.
			return nil
		}
		policy.Status.FirstObservedOperationMonotonicNs = &ns
		return c.Status().Update(ctx, &policy)
	}); err != nil {
		logger.Error("record first observed operation", "policy", policyKey, "cgroupID", obs.cgroupID, "error", err)
	}
}

func evidenceLoop(ctx context.Context, logger *slog.Logger, c client.Client, tracker *podTracker,
	acc *accumulator, bpfAgent *loader.Agent, source evidenceSource, agentImageDigest, nodeName, evidenceNamespace string,
	interval time.Duration, mode lsmdetect.Mode, monitorEpoch, hookDigest string) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	evidenceMode := aiopsv1alpha1.EvidenceModeSimulated
	if mode == lsmdetect.ModeEnforce {
		evidenceMode = aiopsv1alpha1.EvidenceModeReal
	}

	// Task 05 B1/B3: dropCountBaseline is the cumulative node-wide
	// event_counters.Dropped value as of the PREVIOUS tick, so each tick's
	// delta (eventsDroppedSinceLastEvidence) reflects loss since the last
	// evidence emission, not since agent start. lastHeartbeat advances every
	// tick regardless of whether any tracked pod had new events, so a
	// verifier can distinguish "workload quiet" from "monitor dead" (a dead
	// monitor cannot itself keep advancing its own heartbeat).
	var dropCountBaseline uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			signingKey, err := source()
			if err != nil {
				logger.Error("evidence key unavailable", "error", err)
				continue
			}
			heartbeat := time.Now().UTC()
			var eventsDroppedSinceLastEvidence int64
			var cumulativeDropCount int64
			if counters, err := bpfAgent.ReadEventCounters(); err != nil {
				// Unknown loss cannot establish completeness.
				eventsDroppedSinceLastEvidence = -1
				logger.Error("read event counters", "error", err)
			} else {
				if counters.Dropped >= dropCountBaseline {
					eventsDroppedSinceLastEvidence = int64(counters.Dropped - dropCountBaseline)
				} else {
					eventsDroppedSinceLastEvidence = -1
				}
				cumulativeDropCount = int64(counters.Dropped)
				dropCountBaseline = counters.Dropped
			}

			snapshot, frozen := snapshotEvidence(tracker, acc)
			for policyKey, info := range snapshot {
				digest, sequence, ok := emitEvidence(ctx, logger, c, policyKey, info, frozen, signingKey, agentImageDigest, nodeName,
					evidenceNamespace, evidenceMode, monitorEpoch, hookDigest, heartbeat, cumulativeDropCount, eventsDroppedSinceLastEvidence)
				if !ok {
					continue
				}
				tracker.mu.Lock()
				if current, exists := tracker.tracked[policyKey]; exists && current.podUID == info.podUID {
					current.lastEvidenceDigest = digest
					current.evidenceSequence = sequence
					tracker.tracked[policyKey] = current
				}
				tracker.mu.Unlock()
			}
		}
	}
}

// Freeze the binding and its cumulative counters together. Publishing
// one report can take longer than a policy generation, so reading live
// counters later would mix the old identity with a newer observation.
func snapshotEvidence(tracker *podTracker, acc *accumulator) (map[types.NamespacedName]trackedPod, *accumulator) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	acc.mu.Lock()
	defer acc.mu.Unlock()
	snapshot := make(map[types.NamespacedName]trackedPod, len(tracker.tracked))
	frozen := &accumulator{byCID: make(map[uint64]counters, len(tracker.tracked))}
	for k, v := range tracker.tracked {
		snapshot[k] = v
		for _, id := range v.cgroupIDs {
			frozen.byCID[id] = acc.byCID[id]
		}
	}
	return snapshot, frozen
}

func emitEvidence(ctx context.Context, logger *slog.Logger, c client.Client, policyKey types.NamespacedName,
	info trackedPod, acc *accumulator, signingKey crypto.Signer, agentImageDigest, nodeName,
	evidenceNamespace string, evidenceMode aiopsv1alpha1.EvidenceMode, monitorEpoch, hookDigest string,
	heartbeat time.Time, cumulativeDropCount, eventsDroppedSinceLastEvidence int64) (string, int64, bool) {

	if info.authorizationUnknown && info.decisionID == "" {
		logger.Warn("no authenticated decision for evidence", "policy", policyKey)
		return "", 0, false
	}
	ids := info.cgroupIDs
	if k, ok := signingKey.(interface{ Leaf() string }); ok {
		leaf, err := strconv.ParseUint(k.Leaf(), 10, 64)
		if err != nil || leaf == 0 || !slices.Contains(ids, leaf) || evidenceMode != aiopsv1alpha1.EvidenceModeReal {
			return "", 0, false
		}
		ids = []uint64{leaf}
	}
	counters := acc.snapshotAll(ids)
	now := time.Now().UTC()
	monitorID := "agent-" + nodeName
	sequence := info.evidenceSequence + 1

	conformance := "conform"
	if !counters.Valid() {
		logger.Error("invalid behavior counter range", "policy", policyKey)
		return "", 0, false
	}
	if counters.HasDenials() {
		conformance = "violation"
	}
	lossUnknown := eventsDroppedSinceLastEvidence < 0
	if lossUnknown {
		eventsDroppedSinceLastEvidence = 0
	}
	if lossUnknown || eventsDroppedSinceLastEvidence > 0 {
		// Task 05 B1, Q3: observation is known-incomplete for this emission
		// cycle -- a violation could have gone unobserved just as easily as
		// a conforming operation, so "conform" must never be reported here
		// regardless of what the (incomplete) Behavior counters show. This
		// overrides "violation" too: a violation MAY have been missed
		// entirely, but "incomplete" is the honest state either way since we
		// cannot know whether the true event stream contained more.
		conformance = "incomplete"
	}

	// Task 06/C4: AuthorizationState is deliberately independent of
	// conformance -- a revoked pod can still be "conform" (e.g. idle
	// post-revocation, no denied attempts observed yet) or "violation"
	// (actively attempting denied operations post-revocation). Neither
	// implies the other; a verifier must check both.
	authState := "authorized"
	if info.authorizationUnknown {
		authState = "unknown"
	}
	var revokedAtUnix int64
	if info.revokedAt != nil {
		authState = "revoked"
		revokedAtUnix = info.revokedAt.Unix()
	}

	payload := evidence.Payload{
		PolicyRefName:      policyKey.Name,
		PolicyRefNamespace: policyKey.Namespace,
		TargetRefName:      info.targetRef.Name,
		TargetRefNamespace: info.targetRef.Namespace,
		DecisionID:         info.decisionID,
		DecisionHash:       info.decisionHash,
		PolicyHash:         info.policyHash,
		PolicyGeneration:   info.policyGeneration,
		MonitorID:          monitorID,
		NodeName:           nodeName,
		PodUID:             info.podUID,
		// Legacy T aggregates the tracked Pod. Bound T uses one pinned leaf.
		CgroupID:                       fmt.Sprintf("%d", firstOrZero(ids)),
		Conformance:                    conformance,
		EvidenceMode:                   string(evidenceMode),
		AgentImageDigest:               agentImageDigest,
		AgentDigestVerified:            true, // this agent is reporting its own digest; the Operator cross-checks it against the DaemonSet spec
		Behavior:                       counters,
		EvidenceSequence:               sequence,
		PreviousDigest:                 info.lastEvidenceDigest,
		DropCount:                      cumulativeDropCount,
		EventsDroppedSinceLastEvidence: eventsDroppedSinceLastEvidence,
		MonitorEpoch:                   monitorEpoch,
		LastHeartbeat:                  heartbeat.Unix(),
		HookSetDigest:                  hookDigest,
		RevokedAtUnix:                  revokedAtUnix,
		AuthorizationState:             authState,
		LastAuthorizationSyncUnix:      info.lastAuthSync.Unix(),
		IssuedAt:                       now.Unix(),
		ExpiresAt:                      now.Add(10 * time.Minute).Unix(),
	}

	payload.LossUnknown = lossUnknown
	if k, ok := signingKey.(evidence.BoundSigner); ok {
		binding, err := k.Bind(payload)
		if err != nil {
			logger.Warn("TPM evidence outside approved scope", "error", err)
			return "", 0, false
		}
		payload.TrustBinding = binding
	}
	sig, err := evidence.SignWith(signingKey, monitorID, payload)
	if err != nil {
		logger.Error("sign evidence", "policy", policyKey, "error", err)
		return "", 0, false
	}

	obj := &aiopsv1alpha1.RuntimePlacementEvidence{}
	obj.Name = policyKey.Name
	obj.Namespace = evidenceNamespace
	_, err = controllerutil.CreateOrUpdate(ctx, c, obj, func() error {
		obj.Spec.PolicyRef = aiopsv1alpha1.ObjectReference{Name: policyKey.Name, Namespace: policyKey.Namespace}
		obj.Spec.TargetRef = aiopsv1alpha1.ObjectReference{Name: info.targetRef.Name, Namespace: info.targetRef.Namespace}
		obj.Spec.NodeName = nodeName
		return nil
	})
	if err != nil {
		logger.Error("create/update RuntimePlacementEvidence", "policy", policyKey, "error", err)
		return "", 0, false
	}

	obj.Status.DecisionID = payload.DecisionID
	obj.Status.DecisionHash = payload.DecisionHash
	obj.Status.PolicyHash = payload.PolicyHash
	obj.Status.PolicyGeneration = payload.PolicyGeneration
	obj.Status.MonitorID = payload.MonitorID
	obj.Status.PodUID = info.podUID
	obj.Status.CgroupID = payload.CgroupID
	obj.Status.TrustBinding = payload.TrustBinding
	obj.Status.LossUnknown = payload.LossUnknown
	obj.Status.Conformance = conformance
	obj.Status.EvidenceMode = evidenceMode
	obj.Status.AgentIntegrity = aiopsv1alpha1.AgentIntegrityObserved{
		ImageDigest:    agentImageDigest,
		DigestVerified: true,
	}
	obj.Status.Behavior = aiopsv1alpha1.ObservedBehaviorCounters(counters)
	obj.Status.EvidenceSequence = sequence
	obj.Status.PreviousEvidenceDigest = info.lastEvidenceDigest
	obj.Status.DropCount = cumulativeDropCount
	obj.Status.EventsDroppedSinceLastEvidence = eventsDroppedSinceLastEvidence
	obj.Status.MonitorEpoch = monitorEpoch
	obj.Status.LastHeartbeat = metav1.NewTime(heartbeat)
	obj.Status.HookSetDigest = hookDigest
	obj.Status.AuthorizationState = authState
	obj.Status.LastAuthorizationSync = metav1.NewTime(info.lastAuthSync)
	obj.Status.Signature = aiopsv1alpha1.EvidenceSignature{
		Algorithm:     sig.Algorithm,
		KeyIdentifier: sig.KeyIdentifier,
		PayloadDigest: sig.PayloadDigest,
		Signature:     sig.SignatureHex,
		IssuedAt:      metav1.NewTime(sig.IssuedAt),
		ExpiresAt:     metav1.NewTime(sig.ExpiresAt),
	}
	obj.Status.RevokedAt = nil
	if info.revokedAt != nil {
		// As of Task 06/C4, RevokedAt IS part of the signed payload (see
		// evidence.Payload.RevokedAtUnix) -- the security-relevant fact
		// (access denied post-revocation) was already captured
		// independently by the signed Behavior counters, and this makes
		// the revocation timestamp itself a checkable, signed claim too.
		t := metav1.NewTime(*info.revokedAt)
		obj.Status.RevokedAt = &t
	}
	publish := func() error { return c.Status().Update(ctx, obj) }
	var publicationError error
	if _, bound := signingKey.(evidence.BoundSigner); bound {
		publicationError = storeReport(reportRoot, obj, publish)
	} else {
		publicationError = publish()
	}
	if err := publicationError; err != nil {
		logger.Error("update RuntimePlacementEvidence status", "policy", policyKey, "error", err)
		return "", 0, false
	}
	return sig.PayloadDigest, sequence, true
}

// firstObservation is a (cgroup, kernel timestamp) pair pushed onto
// accumulator.firstObserved the moment the FIRST eBPF hook event since the
// last resetFirstEvent is seen for that cgroup -- i.e. a candidate t_c.
type firstObservation struct {
	cgroupID    uint64
	timestampNs uint64
}

// accumulator holds per-cgroup behavior counters, updated from the ring
// buffer reader goroutine and read by the evidence loop. Safe for concurrent use.
type accumulator struct {
	mu          sync.Mutex
	byCID       map[uint64]counters
	firstSeenNs map[uint64]uint64 // cgroupID -> first observed bpf_ktime_get_ns() timestamp since the last resetFirstEvent

	// firstObserved is notified (non-blocking) the first time any event
	// arrives for a cgroup since resetFirstEvent, so a dedicated goroutine
	// can write it to the policy's Status promptly -- t_c needs sub-second
	// attribution, far tighter than the 30s evidence-emission interval this
	// agent otherwise runs on (see artifacts/timing/timestamp-semantics.md).
	firstObserved chan firstObservation
}

// Keep aggregation, the signed payload and the API projection in lockstep.
type counters = evidence.BehaviorCounters

func newAccumulator() *accumulator {
	return &accumulator{
		byCID:       make(map[uint64]counters),
		firstSeenNs: make(map[uint64]uint64),
		// Buffered generously relative to expected first-observation
		// frequency (one send per cgroup per resetFirstEvent, not one per
		// event) so a slow consumer cannot make the ring-buffer reader
		// goroutine block; recordFirstObservedOperation drains it promptly.
		firstObserved: make(chan firstObservation, 256),
	}
}

func (a *accumulator) handle(e bpfobjs.AgentEvent) {
	if e.Decision == 1 {
		name := make([]byte, 0, len(e.Path))
		for _, c := range e.Path {
			if c == 0 {
				break
			}
			name = append(name, byte(c))
		}
		fmt.Printf("H0_DENY %d %d %d %d %q\n", e.TimestampNs, e.CgroupId, e.Tgid, e.Type, name)
	}
	if e.Type == 4 {
		path := make([]byte, 0, len(e.Path))
		for _, c := range e.Path {
			if c == 0 {
				break
			}
			path = append(path, byte(c))
		}
		if string(path) == "/dev/nvidia0" {
			fmt.Printf("H0_DEVICE %d %d %d %d %d %d /dev/nvidia0\n", e.TimestampNs, e.CgroupId, e.Tgid, e.Pid, e.HookMode, e.Decision)
		}
	}

	a.mu.Lock()
	_, alreadySeen := a.firstSeenNs[e.CgroupId]
	if !alreadySeen {
		a.firstSeenNs[e.CgroupId] = e.TimestampNs
	}
	c := a.byCID[e.CgroupId]

	allowed := e.Decision == 0 // DECISION_ALLOWED == 0
	switch e.Type {
	case 1: // EVENT_TYPE_EXEC
		if allowed {
			c.ExecAllowed++
		} else {
			c.ExecDenied++
		}
	case 2: // EVENT_TYPE_FILE_OPEN
		if allowed {
			c.FileOpenAllowed++
		} else {
			c.FileOpenDenied++
		}
	case 3: // EVENT_TYPE_CONNECT
		if allowed {
			c.ConnectAllowed++
		} else {
			c.ConnectDenied++
		}
	case 4: // EVENT_TYPE_DEVICE_OPEN
		if allowed {
			c.DeviceAccessAllowed++
		} else {
			c.DeviceAccessDenied++
		}
	case 6: // EVENT_TYPE_SENDMSG, explicit destination only
		if allowed {
			c.SendmsgAllowed++
		} else {
			c.SendmsgDenied++
		}
	case 7: // EVENT_TYPE_SOCKET_CREATE, denials only
		if !allowed {
			c.SocketCreateDenied++
		}
	case 8: // EVENT_TYPE_BIND_MOUNT, denials only
		if !allowed {
			c.BindMountDenied++
		}
	}
	a.byCID[e.CgroupId] = c
	a.mu.Unlock()

	if !alreadySeen {
		select {
		case a.firstObserved <- firstObservation{cgroupID: e.CgroupId, timestampNs: e.TimestampNs}:
		default:
			// Buffer full (256 outstanding first-observations never drained):
			// drop rather than block the ring-buffer reader goroutine. This
			// cgroup's t_c will simply not be recorded from this event; it is
			// not silently fabricated from anything else.
		}
	}
}

// resetFirstEvent forgets any previously recorded first-observed timestamp
// for cgroupIDs, so the next event correctly becomes the new policy
// generation's t_c rather than a stale prior generation's. Called by
// reconcileOnce exactly when markPolicyEnforcementReady also resets the CRD
// Status's FirstObservedOperationMonotonicNs -- the two must stay in sync.
func (a *accumulator) resetFirstEvent(cgroupIDs []uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range cgroupIDs {
		delete(a.firstSeenNs, id)
	}
}

// snapshotAll sums counters across every cgroup ID belonging to one pod
// (one per container — see cgroupmap's package doc), since evidence is
// reported per pod, not per container.
func (a *accumulator) snapshotAll(cgroupIDs []uint64) counters {
	a.mu.Lock()
	defer a.mu.Unlock()
	var sum counters
	for _, id := range cgroupIDs {
		c := a.byCID[id]
		sum.ExecAllowed += c.ExecAllowed
		sum.ExecDenied += c.ExecDenied
		sum.FileOpenAllowed += c.FileOpenAllowed
		sum.FileOpenDenied += c.FileOpenDenied
		sum.ConnectAllowed += c.ConnectAllowed
		sum.ConnectDenied += c.ConnectDenied
		sum.DeviceAccessAllowed += c.DeviceAccessAllowed
		sum.DeviceAccessDenied += c.DeviceAccessDenied
		sum.SendmsgAllowed += c.SendmsgAllowed
		sum.SendmsgDenied += c.SendmsgDenied
		sum.SocketCreateDenied += c.SocketCreateDenied
		sum.BindMountDenied += c.BindMountDenied
	}
	return sum
}

func (a *accumulator) forgetAll(cgroupIDs []uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range cgroupIDs {
		delete(a.byCID, id)
		delete(a.firstSeenNs, id)
	}
}

func firstOrZero(ids []uint64) uint64 {
	if len(ids) == 0 {
		return 0
	}
	return ids[0]
}
