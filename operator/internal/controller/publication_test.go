package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"github.com/ihsenalaya/runtime-guard-operator/internal/upstream"
	platformcrypto "github.com/ihsenalaya/runtime-guard-operator/pkg/crypto"
	"github.com/ihsenalaya/runtime-guard-operator/pkg/token"
)

func publicationFixture(t *testing.T, hooks interceptor.Funcs) (*AIPlacementDecisionReconciler, ctrl.Request) {
	t.Helper()
	pub, priv, err := platformcrypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	p := validPlacementPayload(time.Now(), "test/d", 1, "nonce-1")
	d := &upstream.AIPlacementDecision{
		ObjectMeta: metav1.ObjectMeta{Name: "d", Namespace: "test", UID: "original",
			Annotations: map[string]string{token.AnnotationKey: mintToken(t, priv, p)}},
		Spec:   upstream.AIPlacementDecisionSpec{TargetRef: upstream.ObjectRef{Name: "workload"}},
		Status: upstream.AIPlacementDecisionStatus{Decision: "allow"},
	}
	anchor := trustAnchorConfigMap("system", "pub", "hex", platformcrypto.PubKeyToHex(pub))
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(d, anchor).
		WithStatusSubresource(&api.RuntimeSecurityPolicy{}).Build()
	r := &AIPlacementDecisionReconciler{
		Client: interceptor.NewClient(c, hooks), APIReader: c,
		AgentImageDigest: testAgentImageDigest, TrustAnchorNamespace: "system",
		TrustAnchorConfigMapName: "pub", TrustAnchorConfigMapKey: "hex",
	}
	return r, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(d)}
}

func TestPolicyPublicationIsIdempotent(t *testing.T) {
	ctx := context.Background()
	reads, writes := 0, 0
	r, req := publicationFixture(t, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
			if key.Name == DecisionLedgerConfigMapName {
				t.Fatal("ledger read from the cache")
			}
			if _, ok := o.(*api.RuntimeSecurityPolicy); ok {
				reads++
			}
			return c.Get(ctx, key, o, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if p, ok := o.(*api.RuntimeSecurityPolicy); ok {
				p.Generation = 1 // the fake client does not assign generations
			}
			return c.Create(ctx, o, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, opts ...client.SubResourceUpdateOption) error {
			writes++
			return c.SubResource(sub).Update(ctx, o, opts...)
		},
	})
	for i := 1; i <= 2; i++ {
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
		if reads != i || writes != 1 {
			t.Fatalf("reconcile %d: %d policy cache reads and %d status writes", i, reads, writes)
		}
	}
	schema := &RuntimeSecurityPolicyReconciler{Client: r.Client}
	if _, err := schema.Reconcile(ctx, req); err != nil || writes != 1 {
		t.Fatalf("secondary schema controller wrote status, writes=%d err=%v", writes, err)
	}
	p := &api.RuntimeSecurityPolicy{}
	if err := r.APIReader.Get(ctx, req.NamespacedName, p); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Ready", "Verified"} {
		if c := meta.FindStatusCondition(p.Status.Conditions, name); c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != 1 {
			t.Fatalf("condition %s missing or stale: %+v", name, c)
		}
	}
	if p.Status.AppliedPolicyGeneration != 0 || p.Status.EnforcementReadyAt != nil {
		t.Fatal("operator reported node enforcement")
	}
}

func TestStandaloneSchemaAcknowledgement(t *testing.T) {
	p := &api.RuntimeSecurityPolicy{ObjectMeta: metav1.ObjectMeta{Generation: 1}}
	if !acknowledgeSchema(p) || acknowledgeSchema(p) {
		t.Fatal("only the first observation should trigger a write")
	}
	p.Generation++
	if !acknowledgeSchema(p) || p.Status.ObservedGeneration != 2 || p.Status.Decision != "" {
		t.Fatalf("unexpected status for standalone policy: %+v", p.Status)
	}
}

func concurrentPolicyChange(ctx context.Context, c client.Client, key client.ObjectKey, change string) error {
	p := &api.RuntimeSecurityPolicy{}
	if err := c.Get(ctx, key, p); err != nil {
		return err
	}
	switch change {
	case "generation":
		p.Generation++
		return c.Update(ctx, p)
	case "owner":
		p.OwnerReferences[0].UID = "new-owner"
		return c.Update(ctx, p)
	case "decision":
		d := &upstream.AIPlacementDecision{}
		if err := c.Get(ctx, key, d); err != nil {
			return err
		}
		d.Status.Decision = "revoked"
		if err := c.Update(ctx, d); err != nil {
			return err
		}
	}
	p.Status.AppliedNodeName = "worker-a"
	return c.Status().Update(ctx, p)
}

func TestPolicyStatusConflict(t *testing.T) {
	for _, change := range []string{"agent-status", "generation", "owner", "decision"} {
		t.Run(change, func(t *testing.T) {
			ctx := context.Background()
			writes := 0
			r, req := publicationFixture(t, interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, opts ...client.SubResourceUpdateOption) error {
					writes++
					if writes == 1 {
						if err := concurrentPolicyChange(ctx, c, client.ObjectKeyFromObject(o), change); err != nil {
							return err
						}
					}
					return c.SubResource(sub).Update(ctx, o, opts...)
				},
			})
			_, err := r.Reconcile(ctx, req)
			p := &api.RuntimeSecurityPolicy{}
			if getErr := r.APIReader.Get(ctx, req.NamespacedName, p); getErr != nil {
				t.Fatal(getErr)
			}
			if change == "agent-status" {
				if err != nil || writes != 2 || p.Status.Decision != "active" || p.Status.AppliedNodeName != "worker-a" {
					t.Fatalf("lost agent update: writes=%d err=%v status=%+v", writes, err, p.Status)
				}
			} else if err == nil || writes != 1 || p.Status.Decision != "" {
				t.Fatalf("stale verdict: writes=%d err=%v status=%+v", writes, err, p.Status)
			}
		})
	}
}

func TestLedgerConflictRechecksVersion(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).Build()
	writer := &AIPlacementDecisionReconciler{Client: c, TrustAnchorNamespace: "system"}
	d := &upstream.AIPlacementDecision{ObjectMeta: metav1.ObjectMeta{Name: "d", Namespace: "test", UID: "source"}}
	reserve := func(r *AIPlacementDecisionReconciler, version int64, nonce string) error {
		return r.reserveDecision(ctx, d, validPlacementPayload(time.Now(), "test/d", version, nonce))
	}
	if err := reserve(writer, 1, "v1"); err != nil {
		t.Fatal(err)
	}
	updates := 0
	r := &AIPlacementDecisionReconciler{TrustAnchorNamespace: "system", APIReader: c, Client: interceptor.NewClient(c, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			updates++
			if updates == 1 {
				if err := reserve(writer, 3, "v3"); err != nil {
					t.Fatal(err)
				}
			}
			return c.Update(ctx, o, opts...)
		},
	})}
	if err := reserve(r, 2, "v2"); !isRollbackError(err) || updates != 1 {
		t.Fatalf("reservation should detect the newer version after conflict, updates=%d err=%v", updates, err)
	}
}

func TestLedgerUnavailableIsRetried(t *testing.T) {
	ctx := context.Background()
	unavailable := true
	r, req := publicationFixture(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if _, ok := o.(*corev1.ConfigMap); ok && unavailable {
				return errors.New("temporary ledger write failure")
			}
			return c.Create(ctx, o, opts...)
		},
	})
	_, err := r.Reconcile(ctx, req)
	if err == nil {
		t.Fatal("storage failure must be retried")
	}
	p := &api.RuntimeSecurityPolicy{}
	if err := r.APIReader.Get(ctx, req.NamespacedName, p); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(p.Status.Conditions, "Verified")
	if p.Status.Decision != "rejected" || cond == nil || cond.Reason != ReasonLedgerUnavailable {
		t.Fatalf("unexpected status %+v", p.Status)
	}
	unavailable = false
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err := r.APIReader.Get(ctx, req.NamespacedName, p); err != nil || p.Status.Decision != "active" {
		t.Fatalf("did not recover: err=%v status=%+v", err, p.Status)
	}
}
