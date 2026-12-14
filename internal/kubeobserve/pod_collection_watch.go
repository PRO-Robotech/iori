// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	maxPodContinuityTime   = 7 * time.Second
	maxExactPodRevisionGap = 8
	minPodWatchServerTTL   = 3 * time.Second
	maxPodWatchServerTTL   = 4 * time.Second
	podMetadataWatchAccept = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"
)

var ErrPodCollectionChanged = fmt.Errorf("%w: selected Pod collection changed", ErrUnavailable)

// ProvePodCollectionUnchanged checks for changes to the installed namespaced
// label selection from the first complete LIST through the second complete
// LIST. Call only for a native Pod collection with monotonically increasing
// decimal revisions. Both inputs must come from this reader's complete LISTs.
// Gaps of up to eight revisions use a complete Exact LIST at each revision.
// Larger gaps use an exact-start namespace metadata watch. Its watermark is a
// covering bookmark or an unrelated event with a strictly later revision. Both
// paths have a seven-second bound and honor the caller's earlier deadline.
func (r *Reader) ProvePodCollectionUnchanged(ctx context.Context, from, through ResourceVersion) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	first, firstOK := positivePodWatchRevision(string(from))
	last, lastOK := positivePodWatchRevision(string(through))
	if !firstOK || !lastOK || first > last {
		return ErrInvalidResponse
	}
	if first == last {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, maxPodContinuityTime)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	if last-first <= maxExactPodRevisionGap {
		return r.proveExactPodListsUnchanged(ctx, credential, from, first, last)
	}
	deadline, _ := ctx.Deadline()
	if time.Until(deadline) < minPodWatchServerTTL {
		return unavailable(ctx)
	}
	baseline, err := r.list(ctx, credential, from)
	if err != nil {
		return err
	}
	selected := make(map[UID]struct{}, len(baseline.Pods))
	for _, pod := range baseline.Pods {
		selected[pod.UID] = struct{}{}
	}

	serverTTL := min(maxPodWatchServerTTL, time.Until(deadline)).Truncate(time.Second)
	if serverTTL < minPodWatchServerTTL {
		return unavailable(ctx)
	}
	endpoint := r.endpoint
	endpoint.RawQuery = url.Values{
		"watch": {"true"}, "allowWatchBookmarks": {"true"},
		"resourceVersion": {string(from)}, "timeoutSeconds": {strconv.FormatInt(int64(serverTTL/time.Second), 10)},
	}.Encode()
	req, err := kubernetesJSONRequest(ctx, endpoint, credential)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", podMetadataWatchAccept)
	resp, err := r.http.Do(req)
	if err != nil {
		return unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return unavailable(ctx)
	}
	if !kubernetesJSONContent(resp) {
		return ErrInvalidResponse
	}
	return readPodMetadataWatchProof(ctx, resp.Body, first, last, r.namespace, r.matchLabels, selected)
}

func (r *Reader) proveExactPodListsUnchanged(ctx context.Context, credential string, from ResourceVersion, first, last uint64) error {
	baseline, err := r.list(ctx, credential, from)
	if err != nil {
		return err
	}
	versions := make(map[UID]ResourceVersion, len(baseline.Pods))
	for _, pod := range baseline.Pods {
		versions[pod.UID] = pod.ResourceVersion
	}
	for revision := first + 1; ; revision++ {
		current, err := r.list(ctx, credential, ResourceVersion(strconv.FormatUint(revision, 10)))
		if err != nil {
			return err
		}
		if len(current.Pods) != len(versions) {
			return ErrPodCollectionChanged
		}
		for _, pod := range current.Pods {
			if versions[pod.UID] != pod.ResourceVersion {
				return ErrPodCollectionChanged
			}
		}
		if revision == last {
			return nil
		}
	}
}

func positivePodWatchRevision(raw string) (uint64, bool) {
	if len(raw) == 0 || len(raw) > 20 || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	return value, err == nil
}
