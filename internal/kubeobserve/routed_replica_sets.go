// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

type routedReplicaSet struct {
	owner OwnerReference
	hash  string
}

type routedReplicaSets struct {
	current  routedReplicaSet
	versions map[UID]ResourceVersion
}

func (r *RoutedDeploymentReader) readRoutedReplicaSets(ctx context.Context, credential string, query RoutedDeploymentQuery,
	deployment routedDeployment,
) (routedReplicaSets, error) {
	scope := r.provenance
	pin := scope.deployment
	deploymentOwner := OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: pin.Name, UID: pin.UID, Controller: true}
	result := routedReplicaSets{versions: make(map[UID]ResourceVersion)}
	hashes := make(map[string]struct{})
	path := "/apis/apps/v1/namespaces/" + scope.namespace + "/replicasets"
	_, err := r.listRoutedObjects(ctx, credential, path, "apps/v1", "ReplicaSetList",
		func(raw json.RawMessage) (string, UID, error) {
			var item retirementReplicaSet
			if item.UnmarshalJSON(raw) != nil || item.namespace != scope.namespace || !matchesLabels(item.labels, scope.matchLabels) {
				return "", "", ErrInvalidResponse
			}
			hash := item.labels[podTemplateHashLabel]
			if !labelName.MatchString(hash) || !slices.Contains(item.owners, deploymentOwner) {
				return "", "", ErrPodProvenanceMismatch
			}
			if _, seen := hashes[hash]; seen {
				return "", "", ErrPodProvenanceMismatch
			}
			matches, err := r.matchesCurrentReplicaSet(raw, item.replicas, hash, query.Replicas, deployment)
			if err != nil {
				return "", "", err
			}
			if matches {
				if result.current.owner.UID != "" {
					return "", "", ErrPodProvenanceMismatch
				}
				result.current = routedReplicaSet{
					owner: OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: item.name, UID: item.uid, Controller: true},
					hash:  hash,
				}
			}
			result.versions[item.uid] = item.version
			hashes[hash] = struct{}{}
			return item.name, item.uid, nil
		})
	if err != nil {
		return routedReplicaSets{}, err
	}
	if result.current.owner.UID == "" {
		return routedReplicaSets{}, ErrPodProvenanceMismatch
	}
	return result, nil
}

func (r *RoutedDeploymentReader) matchesCurrentReplicaSet(raw json.RawMessage, desired int32, hash string,
	expected int32, deployment routedDeployment,
) (bool, error) {
	var metadata, spec, status, selector, template json.RawMessage
	var generation int64
	var deleting *time.Time
	if readObject(raw, map[string]any{"metadata": &metadata, "spec": &spec, "status": &status}) != nil ||
		readObject(metadata, map[string]any{"generation": &generation, "deletionTimestamp": &deleting}) != nil ||
		generation <= 0 || readObject(spec, map[string]any{"selector": &selector, "template": &template}) != nil {
		return false, ErrInvalidResponse
	}
	labels := maps.Clone(r.provenance.matchLabels)
	labels[podTemplateHashLabel] = hash
	shape, err := decodeRoutedPodTemplate(template, hash)
	if err != nil {
		return false, err
	}
	if !routedSelectorMatches(selector, labels) || !matchesLabels(shape.labels, labels) {
		return false, ErrPodProvenanceMismatch
	}
	counts, err := decodeRoutedReplicaStatus(status)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(deployment.template, shape.canonical) {
		if desired != 0 || counts.total != 0 || counts.ready != 0 || counts.terminating != 0 {
			return false, ErrPodProvenanceMismatch
		}
		return false, nil
	}
	if deleting != nil || desired != expected || counts.observed != generation || counts.total != expected ||
		counts.ready != deployment.ready || counts.terminating != 0 {
		return false, ErrPodProvenanceMismatch
	}
	return true, nil
}

// listRoutedObjects reads one bounded, complete list snapshot under the
// observation's single credential and deadline.
func (r *RoutedDeploymentReader) listRoutedObjects(ctx context.Context, credential, path, apiVersion, kind string,
	visit func(json.RawMessage) (string, UID, error),
) (ResourceVersion, error) {
	scope := r.provenance
	endpoint := scope.origin
	endpoint.Path = path
	return readKubernetesCollection(ctx, scope.http, endpoint, credential, apiVersion, kind, r.selector, "", visit)
}

func readKubernetesCollection(ctx context.Context, client *http.Client, endpoint url.URL, credential, apiVersion, kind, selector string,
	exact ResourceVersion, visit func(json.RawMessage) (string, UID, error),
) (ResourceVersion, error) {
	query := url.Values{"labelSelector": {selector}, "limit": {strconv.Itoa(pageSize)}}
	if exact != "" {
		query.Set("resourceVersion", string(exact))
		query.Set("resourceVersionMatch", "Exact")
	}
	names := make(map[string]struct{})
	uids := make(map[UID]struct{})
	tokens := make(map[string]struct{})
	var version ResourceVersion
	remaining := maxBatchBytes
	for range maxPages {
		if remaining == 0 {
			return "", ErrLimit
		}
		endpoint.RawQuery = query.Encode()
		// The first page establishes the snapshot. The continuation token pins later pages.
		raw, status, err := readKubernetesJSON(ctx, client, endpoint, credential, min(remaining, maxPageBytes))
		if status == http.StatusGone {
			return "", ErrExpired
		}
		if err != nil {
			return "", err
		}
		remaining -= len(raw)
		page, err := decodeRoutedList(raw, apiVersion, kind)
		if err != nil {
			return "", err
		}
		if version == "" {
			version = page.version
		}
		if page.version != version || (exact != "" && page.version != exact) {
			return "", ErrInvalidResponse
		}
		if len(uids)+len(page.items) > maxPods {
			return "", ErrLimit
		}
		for _, item := range page.items {
			name, uid, err := visit(item)
			if err != nil {
				return "", err
			}
			_, seenName := names[name]
			_, seenUID := uids[uid]
			if seenName || seenUID {
				return "", ErrInvalidResponse
			}
			names[name], uids[uid] = struct{}{}, struct{}{}
		}
		if ctx.Err() != nil {
			return "", unavailable(ctx)
		}
		if page.next == "" {
			return version, nil
		}
		if _, seen := tokens[page.next]; seen {
			return "", ErrInvalidResponse
		}
		tokens[page.next] = struct{}{}
		query.Set("continue", page.next)
		query.Del("resourceVersion")
		query.Del("resourceVersionMatch")
	}
	return "", ErrLimit
}

type routedListPage struct {
	version ResourceVersion
	next    string
	items   []json.RawMessage
}

func decodeRoutedList(raw []byte, expectedVersion, expectedKind string) (routedListPage, error) {
	var page routedListPage
	var kind, apiVersion string
	var metadata json.RawMessage
	var remaining int64
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &apiVersion, "metadata": &metadata, "items": &page.items,
	}) != nil || apiVersion != expectedVersion || kind != expectedKind || page.items == nil || len(page.items) > pageSize ||
		readObject(metadata, map[string]any{
			"resourceVersion": &page.version, "continue": &page.next, "remainingItemCount": &remaining,
		}) != nil || !validVersion(page.version) || remaining < 0 || (page.next == "" && remaining != 0) ||
		(page.next != "" && !visibleASCII(page.next, maxContinueBytes)) {
		return routedListPage{}, ErrInvalidResponse
	}
	return page, nil
}

type routedPodShape struct {
	labels      podLabels
	annotations podLabels
	account     string
	containers  []routedContainer
	canonical   []byte
}

func (s *routedPodShape) decode(raw json.RawMessage) error {
	var metadata, spec json.RawMessage
	var legacyAccount string
	if readObject(raw, map[string]any{"metadata": &metadata, "spec": &spec}) != nil ||
		readObject(metadata, map[string]any{"labels": &s.labels, "annotations": &s.annotations}) != nil ||
		readObject(spec, map[string]any{
			"serviceAccountName": &s.account, "serviceAccount": &legacyAccount, "containers": &s.containers,
		}) != nil || (legacyAccount != "" && legacyAccount != s.account) || len(s.containers) == 0 {
		return ErrInvalidResponse
	}
	names := make(map[string]struct{}, len(s.containers))
	for _, container := range s.containers {
		if _, seen := names[container.Name]; seen {
			return ErrInvalidResponse
		}
		names[container.Name] = struct{}{}
	}
	return nil
}

func (s routedPodShape) main(name string) (routedContainer, bool) {
	index := slices.IndexFunc(s.containers, func(container routedContainer) bool { return container.Name == name })
	if index == -1 {
		return routedContainer{}, false
	}
	return s.containers[index], true
}

// The Deployment controller compares both embedded templates after dropping
// its generated label. Keep numeric tokens exact when comparing JSON.
func decodeRoutedPodTemplate(raw json.RawMessage, expectedHash string) (routedPodShape, error) {
	var shape routedPodShape
	if !validWorkloadFenceTemplate(raw) || shape.decode(raw) != nil {
		return routedPodShape{}, ErrInvalidResponse
	}
	hash, hasHash := shape.labels[podTemplateHashLabel]
	if hash != expectedHash || hasHash != (expectedHash != "") {
		return routedPodShape{}, ErrPodProvenanceMismatch
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var template map[string]any
	if decoder.Decode(&template) != nil {
		return routedPodShape{}, ErrInvalidResponse
	}
	metadata, _ := template["metadata"].(map[string]any)
	labels, ok := metadata["labels"].(map[string]any)
	if !ok {
		return routedPodShape{}, ErrInvalidResponse
	}
	delete(labels, podTemplateHashLabel)
	canonical, err := json.Marshal(template)
	if err != nil {
		return routedPodShape{}, ErrInvalidResponse
	}
	shape.canonical = canonical
	return shape, nil
}

type routedContainer struct {
	Name, Image   string
	Command, Args []string
}

func (c *routedContainer) UnmarshalJSON(raw []byte) error {
	if readObject(raw, map[string]any{"name": &c.Name, "image": &c.Image, "command": &c.Command, "args": &c.Args}) != nil ||
		!nameform.OK(c.Name) || !visibleASCII(c.Image, maxPageBytes) {
		return ErrInvalidResponse
	}
	return nil
}

func (c routedContainer) matches(other routedContainer) bool {
	return c.Name == other.Name && c.Image == other.Image && slices.Equal(c.Command, other.Command) && slices.Equal(c.Args, other.Args)
}
