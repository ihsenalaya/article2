// Qualification-only conflict stimulus for disposable rgs-check-* fixtures.
// Only one UID-guarded annotation is changed after initial Pod creation.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"
	"os"
	"regexp"
	"sigs.k8s.io/yaml"
	"strconv"
	"time"
)

func ck(e error) {
	if e != nil {
		panic("qualification API failure")
	}
}
func need(b bool) {
	if !b {
		panic("fixture identity failure")
	}
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	var po unstructured.Unstructured
	ck(dec.Decode(&po))
	n := po.GetName()
	ns := po.GetNamespace()
	need(regexp.MustCompile("^rgs-check-[a-f0-9]{12}$").MatchString(n) && ns == "run-"+n && po.GetKind() == "Pod")
	node, _, err := unstructured.NestedString(po.Object, "spec", "nodeName")
	ck(err)
	need(node == "runtimeguard-worker-a")
	cfg, err := clientcmd.BuildConfigFromFlags("", ".kube/runtimeguard-campaign")
	ck(err)
	cfg.QPS = 75
	cfg.Burst = 3
	cfg.Timeout = 4 * time.Second
	cl, err := dynamic.NewForConfig(cfg)
	ck(err)
	pods := cl.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	api := cl.Resource(schema.GroupVersionResource{Group: "aiops.imperium.io", Version: "v1alpha1", Resource: "aiplacementdecisions"}).Namespace(ns)
	// Schedule ONLY the API create call for a new, dedicated fixture.
	// No Pod, decision, launcher or container exists at this point.
	need(len(os.Args) == 2)
	hint, err := strconv.Atoi(os.Args[1])
	ck(err)
	need(hint >= 0 && hint < 1000)
	target := time.Now().Truncate(time.Second).Add(time.Duration(hint) * time.Millisecond)
	if time.Until(target) < 0 {
		target = target.Add(time.Second)
	}
	time.Sleep(time.Until(target))
	dispatch := time.Now().UTC().Format(time.RFC3339Nano)
	pod, err := pods.Create(ctx, &po, meta.CreateOptions{})
	ck(err)
	start := time.Now()
	uid := pod.GetUID()
	ck(enc.Encode(map[string]any{"fixture_dispatch_utc": dispatch, "uid": uid, "name": n, "namespace": ns, "resourceVersion": pod.GetResourceVersion()}))
	var auth struct {
		Raw  string
		Mode string
	}
	ck(dec.Decode(&auth))
	raw, err := base64.StdEncoding.DecodeString(auth.Raw)
	ck(err)
	payload, err := yaml.YAMLToJSON(raw)
	ck(err)
	var obj unstructured.Unstructured
	ck(json.Unmarshal(payload, &obj))
	need(obj.GetName() == n && obj.GetNamespace() == ns && obj.GetKind() == "AIPlacementDecision")
	_, err = api.Create(ctx, &obj, meta.CreateOptions{})
	ck(err)
	_, err = api.Patch(ctx, n, types.MergePatchType, []byte(`{"status":{"decision":"allow"}}`), meta.PatchOptions{}, "status")
	ck(err)
	need(auth.Mode == "retry" || auth.Mode == "disappearance")
	lo, hi := time.Duration(0), time.Second
	limit := 75
	if auth.Mode == "disappearance" {
		limit = 300
		lo = 11 * time.Second
		hi = 15 * time.Second
	}
	time.Sleep(lo - time.Since(start))
	halt := make(chan bool)
	go func() {
		var stop struct{ Stop string }
		if dec.Decode(&stop) == nil && stop.Stop == string(uid) {
			close(halt)
		}
	}()
	rv := pod.GetResourceVersion()
	ticks := 0
ticksLoop:
	for time.Since(start) < hi && ticks < limit {
		select {
		case <-halt:
			break ticksLoop
		default:
		}
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"uid": uid, "annotations": map[string]string{"qualification.runtimeguard.local/tick": fmt.Sprint(ticks)}}})
		p, e := pods.Patch(ctx, n, types.MergePatchType, patch, meta.PatchOptions{})
		ck(e)
		need(p.GetUID() == uid)
		ck(enc.Encode(map[string]any{"rv": p.GetResourceVersion(), "prior_rv": rv, "t_ns": time.Since(start).Nanoseconds(), "ready_at": p.GetAnnotations()["runtime-guard.ai/enforcement-ready-at"]}))
		rv = p.GetResourceVersion()
		ticks++
		time.Sleep(time.Second / 75)
	}
	ck(enc.Encode(map[string]any{"count": ticks, "elapsed_ns": time.Since(start).Nanoseconds()}))
}
