// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

const maxRetirementReplicaSets = 256

// ownedReplicaSetsAtZero freezes the identities and object versions of every
// matching ReplicaSet with zero desired replicas. The caller compares two such
// reads around its Pod observation using the exact pinned Deployment UID.
func (r *Reader) ownedReplicaSetsAtZero(ctx context.Context, deploymentUID UID) (string, error) {
	if r == nil || r.http == nil || !visibleASCII(string(deploymentUID), 512) {
		return "", ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return "", err
	}
	endpoint := r.endpoint
	endpoint.Path = "/apis/apps/v1/namespaces/" + r.namespace + "/replicasets"
	query := url.Values{"labelSelector": {r.selector}, "limit": {strconv.Itoa(pageSize)}}
	versions := make(map[UID]ResourceVersion)
	seenNames := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var collectionVersion ResourceVersion
	remainingBytes := maxBatchBytes
	// Omit resourceVersion and resourceVersionMatch to start a Most Recent
	// LIST. Every continuation must retain that collection snapshot.
	for range maxPages {
		if remainingBytes == 0 {
			return "", ErrLimit
		}
		endpoint.RawQuery = query.Encode()
		raw, status, err := readKubernetesJSON(ctx, r.http, endpoint, credential, min(maxPageBytes, remainingBytes))
		if status == http.StatusGone {
			return "", ErrExpired
		}
		if err != nil {
			return "", err
		}
		remainingBytes -= len(raw)
		page, err := decodeRetirementReplicaSetList(raw)
		if err != nil {
			return "", err
		}
		if collectionVersion == "" {
			collectionVersion = page.version
		}
		if page.version != collectionVersion {
			return "", ErrInvalidResponse
		}
		if len(versions)+len(page.items) > maxRetirementReplicaSets {
			return "", ErrLimit
		}
		for _, item := range page.items {
			_, seenUID := versions[item.uid]
			_, seenName := seenNames[item.name]
			if seenUID || seenName || item.namespace != r.namespace ||
				!matchesLabels(item.labels, r.matchLabels) || !item.controlledBy(deploymentUID) {
				return "", ErrInvalidResponse
			}
			if item.replicas != 0 {
				return "", ErrUnavailable
			}
			versions[item.uid] = item.version
			seenNames[item.name] = struct{}{}
		}
		if ctx.Err() != nil {
			return "", unavailable(ctx)
		}
		if page.next == "" {
			hash := sha256.New()
			for _, uid := range slices.Sorted(maps.Keys(versions)) {
				// UID and version cannot contain NUL.
				fmt.Fprintf(hash, "%s\x00%s\x00", uid, versions[uid])
			}
			return fmt.Sprintf("sha256:%x", hash.Sum(nil)), nil
		}
		if _, duplicate := seenTokens[page.next]; duplicate {
			return "", ErrInvalidResponse
		}
		seenTokens[page.next] = struct{}{}
		query.Set("continue", page.next)
	}
	return "", ErrLimit
}

type retirementReplicaSetList struct {
	version ResourceVersion
	next    string
	items   []retirementReplicaSet
}

func decodeRetirementReplicaSetList(raw []byte) (retirementReplicaSetList, error) {
	var page retirementReplicaSetList
	var kind, version string
	var metadata json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "items": &page.items,
	}) != nil || version != "apps/v1" || kind != "ReplicaSetList" || page.items == nil || len(page.items) > pageSize {
		return retirementReplicaSetList{}, ErrInvalidResponse
	}
	var remaining int64
	if readObject(metadata, map[string]any{
		"resourceVersion": &page.version, "continue": &page.next, "remainingItemCount": &remaining,
	}) != nil || !validVersion(page.version) || remaining < 0 ||
		(page.next == "" && remaining != 0) || (page.next != "" && !visibleASCII(page.next, maxContinueBytes)) {
		return retirementReplicaSetList{}, ErrInvalidResponse
	}
	return page, nil
}

type retirementReplicaSet struct {
	name, namespace string
	uid             UID
	version         ResourceVersion
	labels          podLabels
	owners          []OwnerReference
	replicas        int32
}

func (item *retirementReplicaSet) UnmarshalJSON(raw []byte) error {
	var kind, version string
	var metadata, spec json.RawMessage
	if readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec,
	}) != nil || (version != "" && version != "apps/v1") || (kind != "" && kind != "ReplicaSet") {
		return ErrInvalidResponse
	}
	if readObject(metadata, map[string]any{
		"name": &item.name, "namespace": &item.namespace, "uid": &item.uid, "resourceVersion": &item.version,
		"labels": &item.labels, "ownerReferences": &item.owners,
	}) != nil || !dnsSubdomain(item.name) || !nameform.OK(item.namespace) ||
		!visibleASCII(string(item.uid), 512) || !validVersion(item.version) || !validOwnerReferences(item.owners) {
		return ErrInvalidResponse
	}
	var replicas *int32
	if readObject(spec, map[string]any{"replicas": &replicas}) != nil || replicas == nil || *replicas < 0 {
		return ErrInvalidResponse
	}
	item.replicas = *replicas
	return nil
}

func (item retirementReplicaSet) controlledBy(deploymentUID UID) bool {
	return slices.ContainsFunc(item.owners, func(owner OwnerReference) bool {
		return owner.Controller && owner.Kind == "Deployment" && owner.APIVersion == "apps/v1" && owner.UID == deploymentUID
	})
}
