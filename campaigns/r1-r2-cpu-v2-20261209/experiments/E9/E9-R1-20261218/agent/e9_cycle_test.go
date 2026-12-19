package main

import (
	"bytes"
	"context"
	"encoding/json"
	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
	"io"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"net/http"
	"net/http/httptest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strings"
	"testing"
)

func TestE9ObserveReconcileHTTP(t *testing.T) {
	// Real client-go HTTP exchange with the apiserver replaced by a loopback fixture.
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"apiVersion":"aiops.imperium.io/v1alpha1","kind":"RuntimeSecurityPolicyList","metadata":{"resourceVersion":"1"},"items":[]}`)
	}))
	defer s.Close()
	scheme := runtime.NewScheme()
	if err := aiopsv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	gvk, _, err := scheme.ObjectKinds(&aiopsv1alpha1.RuntimeSecurityPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(gvk[0], meta.RESTScopeNamespace)
	cfg := &rest.Config{Host: s.URL}
	cfg.Wrap(e9Wrap)
	c, err := client.New(cfg, client.Options{Scheme: scheme, Mapper: mapper})
	if err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	ctx, end := e9Begin(context.Background(), &result)
	for _, q := range []context.Context{ctx, context.Background(), ctx} {
		if err := c.List(q, &aiopsv1alpha1.RuntimeSecurityPolicyList{}); err != nil {
			t.Fatal(err)
		}
	}
	end()
	checkE9(t, result.String(), 2)
}

func checkE9(t *testing.T, data string, calls int) {
	t.Helper()
	var row map[string]int64
	if !strings.HasPrefix(data, "E9CYCLE ") || json.Unmarshal([]byte(strings.TrimPrefix(data, "E9CYCLE ")), &row) != nil ||
		len(row) != 3 || row["api_calls"] != int64(calls) || row["duration_ns"] <= 0 || row["end_ns"] < row["duration_ns"] || row["end_ns"] > e9Mono() {
		t.Fatal(data)
	}
}
