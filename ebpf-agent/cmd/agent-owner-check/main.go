// Command agent-owner-check runs the live agent's D -> P verifier, leaf
// binding, owner comparison and plan builder against supplied observations.
// It never loads eBPF, contacts Kubernetes, releases OCI, or asserts map I/O.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/gpugate"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/policy"
	"github.com/ihsenalaya/runtime-guard-ebpf-agent/internal/trustverify"
	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	kjson "sigs.k8s.io/json"
)

type input struct {
	Policy                                  api.RuntimeSecurityPolicy
	Decision                                unstructured.Unstructured
	Pod                                     core.Pod
	DecisionKey, VerifierKey, ExpectedAgent string
	Permit                                  json.RawMessage
	Local                                   gpugate.Local
}
type result struct {
	Trusted     bool                   `json:"trusted"`
	Allowed     bool                   `json:"allowed"`
	Reason      string                 `json:"reason"`
	Attestation *api.AttestationStatus `json:"attestation"`
}

type snapshot struct {
	client.Client
	decision *unstructured.Unstructured
}

func (s snapshot) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	d, ok := obj.(*unstructured.Unstructured)
	if !ok || key != client.ObjectKeyFromObject(s.decision) || d.GroupVersionKind() != s.decision.GroupVersionKind() || s.decision.GetDeletionTimestamp() != nil {
		return errors.New("unavailable source decision")
	}
	*d = *s.decision.DeepCopy()
	return nil
}

// These in-memory callbacks exercise plan translation only.
type simulation struct{ plan *policy.Plan }

func (s *simulation) ApplyPlan(p *policy.Plan) error { s.plan = p; return nil }
func (s *simulation) CheckGPUPlan(p *policy.Plan) error {
	if p == nil || p != s.plan {
		return errors.New("unavailable simulation plan")
	}
	return nil
}

func check(i *input) result {
	pub, e := hex.DecodeString(i.DecisionKey)
	verifier, e2 := hex.DecodeString(i.VerifierKey)
	if e != nil || e2 != nil || len(pub) != ed25519.PublicKeySize || len(verifier) != ed25519.PublicKeySize || ed25519.PublicKey(pub).Equal(ed25519.PublicKey(verifier)) || i.ExpectedAgent == "" {
		return result{Reason: "InvalidAnchors"}
	}
	p, pod := &i.Policy, &i.Pod
	if p.Spec.OwnerRequirements == nil || p.DeletionTimestamp != nil || pod.DeletionTimestamp != nil ||
		pod.Spec.NodeName == "" || pod.UID == "" || pod.Namespace != p.Spec.TargetRef.Namespace || pod.Name != p.Spec.TargetRef.Name ||
		pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName != "nvidia" || len(pod.Spec.Containers) != 1 || len(pod.Spec.EphemeralContainers) > 0 {
		return result{Reason: "InvalidOwnerTarget"}
	}
	ctr := pod.Spec.Containers[0]
	count := ctr.Resources.Limits["nvidia.com/gpu"]
	if count.String() != "1" || ctr.Image != p.Spec.Binding.ImageDigest || ctr.Name == "" || ctr.Name != i.Local.Name {
		return result{Reason: "InvalidGPUContainer"}
	}
	for _, s := range pod.Status.ContainerStatuses {
		if s.Name == ctr.Name && s.ContainerID != "" && s.ContainerID != "containerd://"+i.Local.Container {
			return result{Reason: "ContainerChanged"}
		}
	}
	r := trustverify.Verify(context.Background(), snapshot{decision: &i.Decision}, pub, trustverify.NewReplayLedger(), p, string(pod.UID), pod.Spec.NodeName, i.ExpectedAgent)
	if !r.Trusted {
		return result{Reason: r.Reason}
	}
	_, err := gpugate.Apply(&simulation{}, p, r, []uint64{i.Local.LeafID}, i.Permit, verifier, func() (gpugate.Local, error) { return i.Local, nil })
	out := result{Trusted: true, Attestation: p.Status.Attestation}
	if err != nil {
		out.Reason = err.Error()
		return out
	}
	if out.Attestation == nil || !out.Attestation.Allowed || out.Attestation.ValidUntil <= time.Now().Unix() {
		out.Reason = "NoLiveOwnerGrant"
		return out
	}
	out.Allowed = true
	out.Reason = out.Attestation.Reason
	return out
}
func main() {
	file := flag.String("input", "", "snapshot JSON path")
	flag.Parse()
	data, e := os.ReadFile(*file)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var i input
	if issues, e := kjson.UnmarshalStrict(data, &i); e != nil || len(issues) > 0 {
		fmt.Fprintln(os.Stderr, "invalid input", e, issues)
		os.Exit(1)
	}
	r := check(&i)
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		os.Exit(1)
	}
	if !r.Allowed {
		os.Exit(2)
	}
}
