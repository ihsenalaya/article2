// collect-evidence records RuntimeGuard API observations from a dedicated
// validation namespace. It makes no writes to Kubernetes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"
)

type observation struct {
	Type            string                     `json:"type"`
	ReceivedUTC     time.Time                  `json:"received_utc"`
	CollectorNanos  int64                      `json:"collector_monotonic_ns"`
	ResourceVersion string                     `json:"resource_version,omitempty"`
	Object          *unstructured.Unstructured `json:"object,omitempty"`
	Detail          string                     `json:"detail,omitempty"`
}

func collect(ctx context.Context, resource dynamic.ResourceInterface, selector string, out io.Writer) error {
	encoder := json.NewEncoder(out)
	start := time.Now()
	emit := func(kind, cursor string, object *unstructured.Unstructured, detail string) error {
		now := time.Now()
		return encoder.Encode(observation{kind, now.UTC(), now.Sub(start).Nanoseconds(), cursor, object, detail})
	}

	snapshot, err := resource.List(ctx, metav1.ListOptions{FieldSelector: selector})
	if err != nil {
		return fmt.Errorf("list starting state: %w", err)
	}
	cursor := snapshot.GetResourceVersion()
	if cursor == "" {
		return errors.New("list returned no resource version")
	}
	if err := emit("LIST_START", cursor, nil, ""); err != nil {
		return err
	}
	for i := range snapshot.Items {
		if err := emit("SNAPSHOT", snapshot.Items[i].GetResourceVersion(), &snapshot.Items[i], ""); err != nil {
			return err
		}
	}
	var failures int
	for ctx.Err() == nil {
		window := int64(45)
		stream, err := resource.Watch(ctx, metav1.ListOptions{
			FieldSelector: selector, ResourceVersion: cursor, AllowWatchBookmarks: true, TimeoutSeconds: &window,
		})
		if err == nil {
			if err := emit("WATCH_OPEN", cursor, nil, ""); err != nil {
				stream.Stop()
				return err
			}
			cursor, err = consume(ctx, stream, emit, cursor)
			stream.Stop()
		}
		if ctx.Err() != nil {
			break
		}
		if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
			if writeErr := emit("WATCH_GAP", cursor, nil, err.Error()); writeErr != nil {
				return errors.Join(err, writeErr)
			}
			return fmt.Errorf("resource version expired; intermediate observations are unavailable: %w", err)
		}
		if err != nil {
			if writeErr := emit("WATCH_ERROR", cursor, nil, err.Error()); writeErr != nil {
				return errors.Join(err, writeErr)
			}
			// A Kubernetes error can be transient. A failed journal write
			// cannot be recovered without losing the observation.
			var journalErr *writeError
			if errors.As(err, &journalErr) || apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
				return err
			}
			failures++
			if failures >= 5 {
				return fmt.Errorf("five consecutive watch errors: %w", err)
			}
		} else {
			failures = 0
			if err := emit("WATCH_CLOSED", cursor, nil, "reconnecting from last recorded resource version"); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
	return emit("COLLECTION_STOPPED", cursor, nil, ctx.Err().Error())
}

type writeError struct{ error }

func consume(ctx context.Context, stream watch.Interface,
	emit func(string, string, *unstructured.Unstructured, string) error, cursor string) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return cursor, ctx.Err()
		case event, open := <-stream.ResultChan():
			if !open {
				return cursor, nil
			}
			if event.Type == watch.Error {
				return cursor, apierrors.FromObject(event.Object)
			}
			object, ok := event.Object.(*unstructured.Unstructured)
			if !ok || object.GetResourceVersion() == "" {
				return cursor, fmt.Errorf("watch event %s has no usable resource version", event.Type)
			}
			rv := object.GetResourceVersion()
			if err := emit(string(event.Type), rv, object, ""); err != nil {
				return cursor, &writeError{err}
			}
			cursor = rv
		}
	}
}

func run() error {
	contextName := flag.String("context", "", "explicit Kubernetes context")
	kubeconfig := flag.String("kubeconfig", "", "optional kubeconfig file")
	namespace := flag.String("namespace", "", "dedicated RuntimeGuard evidence or policy namespace")
	kind := flag.String("resource", "evidence", "evidence or policy")
	name := flag.String("name", "", "optional exact object name")
	output := flag.String("out", "", "new JSONL file")
	duration := flag.Duration("duration", 0, "required positive collection duration")
	flag.Parse()
	if *contextName == "" || *namespace == "" || *output == "" || *duration <= 0 {
		return errors.New("context, namespace, out and a positive duration are required")
	}
	var plural string
	switch *kind {
	case "evidence":
		plural = "runtimeplacementevidences"
	case "policy":
		plural = "runtimesecuritypolicies"
	default:
		return errors.New("resource must be evidence or policy")
	}

	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = *kubeconfig
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: *contextName})
	cfg, err := loader.ClientConfig()
	if err != nil {
		return err
	}
	kube, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	base, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(base, *duration)
	defer cancel()
	selector := ""
	if *name != "" {
		selector = fields.OneTermEqualSelector("metadata.name", *name).String()
	}
	gvr := schema.GroupVersionResource{Group: "aiops.imperium.io", Version: "v1alpha1", Resource: plural}
	err = collect(ctx, kube.Resource(gvr).Namespace(*namespace), selector, f)
	return errors.Join(err, f.Sync(), f.Close())
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
