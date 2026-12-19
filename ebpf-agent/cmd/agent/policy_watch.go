package main

import (
	"context"
	"log/slog"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"

	aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1"
)

// A stalled API request must not block watching revocations or create an
// unbounded backlog of obsolete generations of a single policy.
func policyUpdates(ctx context.Context, changes workqueue.Interface) <-chan types.NamespacedName {
	updates := make(chan types.NamespacedName)
	go func() {
		for {
			item, stop := changes.Get()
			if stop {
				return
			}
			select {
			case <-ctx.Done():
				changes.Done(item)
				return
			case updates <- item.(types.NamespacedName):
				changes.Done(item)
			}
		}
	}()
	return updates
}

type watchedRevision struct {
	uid         types.UID
	generation  int64
	terminating bool
}

type watchedPolicies map[types.NamespacedName]watchedRevision

func (seen watchedPolicies) changed(p *aiopsv1alpha1.RuntimeSecurityPolicy) bool {
	k := client.ObjectKeyFromObject(p)
	rev := watchedRevision{p.UID, p.Generation, p.DeletionTimestamp != nil}
	if prior, ok := seen[k]; ok && prior == rev {
		return false // Includes the agent's own status writes.
	}
	seen[k] = rev
	return true
}

// The periodic full poll remains authoritative across watch interruptions.
// The optional direct revocation path continues to run independently.
func watchPolicyLoop(ctx context.Context, logger *slog.Logger, watchClient client.WithWatch, tracker *podTracker,
	bpfAgent policyWriter, directRevoke bool, changes workqueue.Interface) {
	var rv string
	seen := watchedPolicies{}
	for ctx.Err() == nil {
		w, err := watchClient.Watch(ctx, &aiopsv1alpha1.RuntimeSecurityPolicyList{}, &client.ListOptions{
			Raw: &metav1.ListOptions{ResourceVersion: rv, AllowWatchBookmarks: true},
		})
		if err != nil {
			if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
				rv, seen = "", watchedPolicies{}
			}
			logger.Error("watch RuntimeSecurityPolicy", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}

	stream:
		for {
			var event watch.Event
			var open bool
			select {
			case <-ctx.Done():
				w.Stop()
				return
			case event, open = <-w.ResultChan():
				if !open {
					break stream
				}
			}
			if event.Type == watch.Error {
				logger.Warn("policy watch interrupted, polling remains active")
				err := apierrors.FromObject(event.Object)
				if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
					rv, seen = "", watchedPolicies{}
				}
				break
			}
			p, ok := event.Object.(*aiopsv1alpha1.RuntimeSecurityPolicy)
			if !ok {
				continue
			}
			rv = p.ResourceVersion // Resume even after a quiet bookmark.
			key := client.ObjectKeyFromObject(p)
			switch event.Type {
			case watch.Deleted:
				delete(seen, key)
				if directRevoke {
					revokeTrackedPolicy(logger, tracker, bpfAgent, key, "watch")
				}
				if changes != nil {
					changes.Add(key) // compensate for an in-flight grant or a recreate
				}
			case watch.Added, watch.Modified:
				if changes != nil && seen.changed(p) {
					changes.Add(key)
				}
			}
		}
		w.Stop()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
