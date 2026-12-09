package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

type journalWriter struct{ events chan observation }

func (w journalWriter) Write(b []byte) (int, error) {
	var event observation
	if err := json.Unmarshal(b, &event); err != nil {
		return 0, err
	}
	w.events <- event
	return len(b), nil
}

func TestCapturesSuccessiveStatusesFromKubernetesAPI(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		assets = filepath.Join("..", "..", "bin", "k8s", "1.29.0-"+runtime.GOOS+"-"+runtime.GOARCH)
	}
	for _, bin := range []string{"etcd", "kube-apiserver"} {
		if _, err := os.Stat(filepath.Join(assets, bin)); err != nil {
			t.Skipf("envtest assets are required: %v", err)
		}
	}
	environment := &envtest.Environment{
		BinaryAssetsDirectory: assets,
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	kube, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gvr := schema.GroupVersionResource{Group: "aiops.imperium.io", Version: "v1alpha1", Resource: "runtimeplacementevidences"}
	resource := kube.Resource(gvr).Namespace("default")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	object := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "aiops.imperium.io/v1alpha1",
		"kind":       "RuntimePlacementEvidence",
		"metadata":   map[string]any{"name": "watch-check"},
		"spec": map[string]any{
			"nodeName":  "api-validation",
			"policyRef": map[string]any{"name": "watch-check"},
			"targetRef": map[string]any{"name": "watch-check"},
		},
	}}
	object, err = resource.Create(ctx, object, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan observation, 32)
	finished := make(chan error, 1)
	go func() { finished <- collect(ctx, resource, "metadata.name=watch-check", journalWriter{events}) }()
	for {
		select {
		case event := <-events:
			if event.Type == "WATCH_OPEN" {
				goto active
			}
		case err := <-finished:
			t.Fatalf("collector stopped before opening watch: %v", err)
		case <-ctx.Done():
			t.Fatal("collector did not open a watch")
		}
	}
active:
	expected := []string{"conform", "incomplete", "conform"}
	for i, verdict := range expected {
		err := unstructured.SetNestedMap(object.Object, map[string]any{
			"evidenceSequence": int64(i + 1), "conformance": verdict,
			"agentIntegrity": map[string]any{
				"imageDigest":    "validation-fixture@sha256:" + strings.Repeat("0", 64),
				"digestVerified": false,
			},
		}, "status")
		if err != nil {
			t.Fatal(err)
		}
		object, err = resource.UpdateStatus(ctx, object, metav1.UpdateOptions{})
		if err != nil {
			t.Fatal(err)
		}
	}
	next := 0
	var lastMonotonic int64
	for next < len(expected) {
		select {
		case event := <-events:
			if event.Type != "MODIFIED" {
				continue
			}
			sequence, _, _ := unstructured.NestedInt64(event.Object.Object, "status", "evidenceSequence")
			verdict, _, _ := unstructured.NestedString(event.Object.Object, "status", "conformance")
			if sequence != int64(next+1) || verdict != expected[next] || event.CollectorNanos <= lastMonotonic {
				t.Fatalf("unexpected status at index %d: seq=%d verdict=%s monotonic=%d", next, sequence, verdict, event.CollectorNanos)
			}
			lastMonotonic = event.CollectorNanos
			next++
		case err := <-finished:
			t.Fatalf("collector stopped before recording all revisions: %v", err)
		case <-ctx.Done():
			t.Fatal("collector did not record all Kubernetes status revisions")
		}
	}
	cancel()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}
