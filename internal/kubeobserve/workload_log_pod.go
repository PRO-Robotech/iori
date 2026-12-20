// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func (r *Reader) CloseIdleConnections() { r.http.CloseIdleConnections() }

// ReadWorkloadLogPod confirms an exact final Deployment Pod CREATE against the
// persisted shape, using the installed reader's existing Pod LIST permission.
// The caller checks the pinned Namespace, SA and Deployment/ReplicaSet chain.
// A Failed, Pending or restarting application can have usable log provenance.
func (r *Reader) ReadWorkloadLogPod(ctx context.Context, query PodProvenanceQuery) (time.Time, error) {
	if r == nil || ctx == nil || !query.valid() || query.Owner.Kind != "ReplicaSet" || query.FinalCreateDigest == "" {
		return time.Time{}, ErrInvalidPodProvenanceQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return time.Time{}, err
	}
	endpoint := r.endpoint
	endpoint.RawQuery = url.Values{"fieldSelector": {"metadata.name=" + query.Name}, "labelSelector": {r.selector}, "limit": {"2"}}.Encode()
	raw, _, err := readKubernetesJSON(ctx, r.http, endpoint, credential, maxPageBytes)
	if err != nil {
		return time.Time{}, err
	}
	return decodeWorkloadLogPod(raw, r, query)
}

func decodeWorkloadLogPod(raw []byte, r *Reader, query PodProvenanceQuery) (time.Time, error) {
	page, err := decodePodList(raw)
	if err != nil || page.Continue != "" {
		return time.Time{}, ErrInvalidResponse
	}
	if len(page.Items) != 1 {
		return time.Time{}, ErrPodProvenanceMismatch
	}
	pod := page.Items[0]
	if !r.inScope(pod) || pod.Name != query.Name || pod.UID != query.UID || pod.DeletionTimestamp != nil ||
		pod.ServiceAccountName != query.ServiceAccountName || !slices.Contains(pod.OwnerReferences, query.Owner) ||
		(query.ResourceVersion != "" && pod.ResourceVersion != query.ResourceVersion) {
		return time.Time{}, ErrPodProvenanceMismatch
	}
	var items []json.RawMessage
	if err := readObject(raw, map[string]any{"items": &items}); err != nil || len(items) != 1 {
		return time.Time{}, ErrInvalidResponse
	}
	// Kubernetes can omit TypeMeta from items in a typed PodList. Reconstruct
	// it only after validating the list and everything supplied in the item.
	object, err := nativecreate.DecodeObject(items[0])
	if err != nil {
		return time.Time{}, ErrInvalidResponse
	}
	object["apiVersion"], object["kind"] = "v1", "Pod"
	body, err := json.Marshal(object)
	if err != nil {
		return time.Time{}, ErrInvalidResponse
	}
	if err := verifyPodShape(body, query.FinalCreateDigest, nil); err != nil {
		return time.Time{}, err
	}
	var metadata json.RawMessage
	var created time.Time
	if readObject(body, map[string]any{"metadata": &metadata}) != nil ||
		readObject(metadata, map[string]any{"creationTimestamp": &created}) != nil || created.IsZero() {
		return time.Time{}, ErrInvalidResponse
	}
	return created, nil
}
