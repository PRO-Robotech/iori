// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gowebpki/jcs"
	"golang.org/x/sync/errgroup"
)

type managedHTTPSTrafficCollection struct {
	namespace, path, version, kind string
	labels                         map[string]string
}

type managedHTTPSCollectionStamp struct {
	version ResourceVersion
	digest  [sha256.Size]byte
}

type managedHTTPSCollectionSnapshot struct {
	revision ResourceVersion
	objects  map[UID]managedHTTPSCollectionStamp
}

func managedHTTPSCollections(plan *ManagedHTTPSRoute) (managedHTTPSTrafficCollection, managedHTTPSTrafficCollection) {
	ns := plan.target.Address.AccountID
	return managedHTTPSTrafficCollection{
			namespace: ns, path: "/api/v1/namespaces/" + ns + "/pods",
			version: "v1", kind: "PodList", labels: plan.target.Selector,
		}, managedHTTPSTrafficCollection{
			namespace: ns, path: "/apis/discovery.k8s.io/v1/namespaces/" + ns + "/endpointslices",
			version: "discovery.k8s.io/v1", kind: "EndpointSliceList",
			labels: map[string]string{managedHTTPSServiceNameLabel: plan.backendName()},
		}
}

func (o *ManagedHTTPSObserver) readTrafficCollection(ctx context.Context, token string, collection managedHTTPSTrafficCollection,
	exact ResourceVersion, check func(json.RawMessage) error,
) (managedHTTPSCollectionSnapshot, error) {
	endpoint := o.origin
	endpoint.Path = collection.path
	selector, ok := equalitySelector(collection.labels)
	if !ok {
		return managedHTTPSCollectionSnapshot{}, ErrInvalidConfig
	}
	objects := make(map[UID]managedHTTPSCollectionStamp)
	revision, err := readKubernetesCollection(ctx, o.api, endpoint, token, collection.version, collection.kind, selector,
		exact, func(raw json.RawMessage) (string, UID, error) {
			var metadata json.RawMessage
			var name, namespace string
			var labels podLabels
			var deleting *time.Time
			var uid UID
			var version ResourceVersion
			if readObject(raw, map[string]any{"metadata": &metadata}) != nil ||
				readObject(metadata, map[string]any{"name": &name, "namespace": &namespace, "uid": &uid,
					"resourceVersion": &version, "labels": &labels, "deletionTimestamp": &deleting,
				}) != nil || namespace != collection.namespace || !dnsSubdomain(name) ||
				!routeReferenceUID(string(uid)) || !validVersion(version) || !matchesLabels(labels, collection.labels) {
				return "", "", ErrInvalidResponse
			}
			if deleting != nil && collection.kind == "EndpointSliceList" {
				return "", "", ErrManagedHTTPSPending
			}
			canonical, err := jcs.Transform(raw)
			if err != nil {
				return "", "", ErrInvalidResponse
			}
			objects[uid] = managedHTTPSCollectionStamp{version: version, digest: sha256.Sum256(canonical)}
			if check != nil {
				if err := check(raw); err != nil {
					return "", "", err
				}
			}
			return name, uid, nil
		})
	if err != nil {
		return managedHTTPSCollectionSnapshot{}, err
	}
	return managedHTTPSCollectionSnapshot{revision: revision, objects: objects}, nil
}

func (o *ManagedHTTPSObserver) proveTrafficContinuity(ctx context.Context, token string, plan *ManagedHTTPSRoute,
	first, last managedHTTPSTrafficRead,
) error {
	if first.replicaSet != last.replicaSet || !maps.Equal(first.pods.objects, last.pods.objects) ||
		!maps.Equal(first.slices.objects, last.slices.objects) {
		return fmt.Errorf("%w: backend set changed during HTTPS probe", ErrManagedHTTPSPending)
	}
	ctx, cancel := context.WithTimeout(ctx, maxPodContinuityTime)
	defer cancel()
	pods, endpoints := managedHTTPSCollections(plan)
	group, checking := errgroup.WithContext(ctx)
	group.Go(func() error {
		return o.proveTrafficCollection(checking, token, pods, first.pods, last.pods.revision)
	})
	group.Go(func() error {
		return o.proveTrafficCollection(checking, token, endpoints, first.slices, last.slices.revision)
	})
	return group.Wait()
}

// Matching boundary lists alone can miss an object created and removed
// between them. Inspect the intervening native revisions or obtain a
// continuous metadata watch watermark over the entire namespace.
func (o *ManagedHTTPSObserver) proveTrafficCollection(ctx context.Context, token string, collection managedHTTPSTrafficCollection,
	open managedHTTPSCollectionSnapshot, closeRevision ResourceVersion,
) error {
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	first, firstOK := positivePodWatchRevision(string(open.revision))
	last, lastOK := positivePodWatchRevision(string(closeRevision))
	if !firstOK || !lastOK || first > last {
		return ErrInvalidResponse
	}
	if last-first > maxExactPodRevisionGap {
		return o.watchTrafficCollection(ctx, token, collection, open, first, last)
	}
	if first == last {
		return nil
	}
	for next := first + 1; next < last; next++ {
		at := ResourceVersion(strconv.FormatUint(next, 10))
		view, err := o.readTrafficCollection(ctx, token, collection, at, nil)
		if err != nil {
			return fmt.Errorf("managed HTTPS %s continuity: %w", collection.kind, err)
		}
		if !maps.Equal(open.objects, view.objects) {
			return fmt.Errorf("%w: %s changed during probe", ErrManagedHTTPSPending, collection.kind)
		}
	}
	return nil
}

func (o *ManagedHTTPSObserver) watchTrafficCollection(ctx context.Context, token string, collection managedHTTPSTrafficCollection,
	open managedHTTPSCollectionSnapshot, first, last uint64,
) error {
	deadline, bounded := ctx.Deadline()
	ttl := min(maxPodWatchServerTTL, time.Until(deadline)).Truncate(time.Second)
	if !bounded || ttl < minPodWatchServerTTL {
		return unavailable(ctx)
	}
	endpoint := o.origin
	endpoint.Path = collection.path
	endpoint.RawQuery = url.Values{
		"watch": {"true"}, "allowWatchBookmarks": {"true"}, "resourceVersion": {string(open.revision)},
		"timeoutSeconds": {strconv.FormatInt(int64(ttl/time.Second), 10)},
	}.Encode()
	req, err := kubernetesJSONRequest(ctx, endpoint, token)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", podMetadataWatchAccept)
	resp, err := o.api.Do(req)
	if err != nil {
		return unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !kubernetesJSONContent(resp) {
		return ErrInvalidResponse
	}
	selected := make(map[UID]struct{}, len(open.objects))
	for uid := range open.objects {
		selected[uid] = struct{}{}
	}
	err = readPodMetadataWatchProof(ctx, resp.Body, first, last, collection.namespace, collection.labels, selected)
	if errors.Is(err, ErrPodCollectionChanged) {
		return fmt.Errorf("%w: %s changed during probe", ErrManagedHTTPSPending, collection.kind)
	}
	return err
}
