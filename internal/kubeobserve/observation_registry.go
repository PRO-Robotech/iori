// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	ObservationRegistryNamespace = "prt-observability"
	ObservationRegistryName      = "iori-observation-registry"
	ObservationRegistryKey       = "registry.json"

	observationRegistryPath = "/api/v1/namespaces/" + ObservationRegistryNamespace + "/configmaps/" + ObservationRegistryName
	// The API encodes the registry JSON as a string inside the ConfigMap JSON.
	maxObservationConfigMapBytes = 2 << 20
)

// ErrObservationRegistryConflict permits a fresh read after a confirmed
// Kubernetes resourceVersion conflict on the exact ConfigMap.
var ErrObservationRegistryConflict = fmt.Errorf("%w: observation registry update conflict", ErrUnavailable)

// ObservationRegistryRecord carries one read of the pinned ConfigMap.
type ObservationRegistryRecord struct {
	UID             UID
	ResourceVersion ResourceVersion
	JSON            string
	object          map[string]json.RawMessage
}

type ObservationRegistryClient struct {
	endpoint    url.URL
	client      *http.Client
	credentials CredentialProvider
	timeout     time.Duration
	uid         UID
}

// NewObservationRegistryClient pins the UID of the Helm-created registry at
// the trusted API origin. Readers only need get on this ConfigMap. Only the
// publisher needs update in addition to get.
func NewObservationRegistryClient(kube RouteReferenceReaderConfig, uid UID) (*ObservationRegistryClient, error) {
	if !routeReferenceUID(string(uid)) {
		return nil, ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(kube.Origin, kube.RootCAs, kube.Credentials, kube.Timeout)
	if err != nil {
		return nil, err
	}
	endpoint.Path = observationRegistryPath
	return &ObservationRegistryClient{
		endpoint: endpoint, client: client, credentials: kube.Credentials, timeout: kube.Timeout, uid: uid,
	}, nil
}

func (c *ObservationRegistryClient) Close() error {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
	return nil
}

// Read obtains the most recent version of the exact ConfigMap.
func (c *ObservationRegistryClient) Read(ctx context.Context) (ObservationRegistryRecord, error) {
	if ctx == nil || c == nil || c.client == nil {
		return ObservationRegistryRecord{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	credential, err := readCredential(ctx, c.credentials)
	if err != nil {
		return ObservationRegistryRecord{}, err
	}
	raw, _, err := readKubernetesJSON(ctx, c.client, c.endpoint, credential, maxObservationConfigMapBytes)
	if err != nil {
		return ObservationRegistryRecord{}, err
	}
	record, err := decodeObservationRegistryRecord(raw, c.uid)
	if ctx.Err() != nil {
		return ObservationRegistryRecord{}, unavailable(ctx)
	}
	return record, err
}

// CompareAndSwap updates only the registry data while preserving the UID,
// resourceVersion and metadata of the previous read. The update response
// must confirm the same UID, the submitted data and a new resourceVersion.
func (c *ObservationRegistryClient) CompareAndSwap(ctx context.Context, before ObservationRegistryRecord, registryJSON string) error {
	if ctx == nil || c == nil || c.client == nil || before.UID != c.uid || registryJSON == "" {
		return ErrInvalidConfig
	}
	beforeMeta, err := observationRegistryMetadata(before.object["metadata"], c.uid)
	if err != nil || beforeMeta.version != before.ResourceVersion {
		return ErrInvalidConfig
	}
	if before.JSON == registryJSON {
		return ctx.Err()
	}
	object := maps.Clone(before.object)
	data, err := json.Marshal(map[string]string{ObservationRegistryKey: registryJSON})
	if err != nil {
		return ErrInvalidConfig
	}
	object["data"] = data
	body, err := json.Marshal(object)
	if err != nil {
		return ErrInvalidConfig
	}
	if len(body) > maxObservationConfigMapBytes {
		return ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	credential, err := readCredential(ctx, c.credentials)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Authorization", "Bearer "+credential)
	resp, err := c.client.Do(req)
	if err != nil {
		return unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		return unavailable(ctx)
	}
	if !kubernetesJSONContent(resp) {
		return ErrInvalidResponse
	}
	if resp.ContentLength > maxObservationConfigMapBytes {
		return ErrLimit
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxObservationConfigMapBytes+1))
	if err != nil || ctx.Err() != nil {
		return unavailable(ctx)
	}
	if len(raw) > maxObservationConfigMapBytes {
		return ErrLimit
	}
	if resp.StatusCode == http.StatusConflict {
		return observationRegistryConflict(raw)
	}
	after, err := decodeObservationRegistryRecord(raw, c.uid)
	if err != nil || after.ResourceVersion == before.ResourceVersion || after.JSON != registryJSON {
		return ErrInvalidResponse
	}
	afterMeta, err := observationRegistryMetadata(after.object["metadata"], c.uid)
	if err != nil || !maps.Equal(afterMeta.labels, beforeMeta.labels) || !maps.Equal(afterMeta.annotations, beforeMeta.annotations) {
		return ErrInvalidResponse
	}
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	return nil
}

func decodeObservationRegistryRecord(raw []byte, uid UID) (ObservationRegistryRecord, error) {
	if _, err := nativecreate.DecodeObject(raw); err != nil {
		return ObservationRegistryRecord{}, ErrInvalidResponse
	}
	var apiVersion, kind string
	var data, binaryData map[string]string
	var immutable bool
	object := make(map[string]json.RawMessage)
	fields := map[string]any{
		"apiVersion": &apiVersion, "kind": &kind,
		"data": &data, "binaryData": &binaryData, "immutable": &immutable,
	}
	if readMembers(raw, func(key string, value json.RawMessage) error {
		if key != "metadata" {
			field, known := fields[key]
			if !known || bytes.Equal(value, []byte("null")) || json.Unmarshal(value, field) != nil {
				return ErrInvalidResponse
			}
		}
		if key != "data" {
			object[key] = bytes.Clone(value)
		}
		return nil
	}) != nil || apiVersion != "v1" || kind != "ConfigMap" || immutable ||
		len(binaryData) != 0 || len(data) != 1 || data[ObservationRegistryKey] == "" {
		return ObservationRegistryRecord{}, ErrInvalidResponse
	}
	state, err := observationRegistryMetadata(object["metadata"], uid)
	if err != nil {
		return ObservationRegistryRecord{}, err
	}
	return ObservationRegistryRecord{UID: uid, ResourceVersion: state.version, JSON: data[ObservationRegistryKey], object: object}, nil
}

type observationConfigMapMetadata struct {
	version     ResourceVersion
	labels      map[string]string
	annotations map[string]string
}

func observationRegistryMetadata(raw json.RawMessage, uid UID) (observationConfigMapMetadata, error) {
	var state observationConfigMapMetadata
	var name, namespace string
	var actualUID UID
	var deleting *time.Time
	var owners []json.RawMessage
	if readObject(raw, map[string]any{
		"name": &name, "namespace": &namespace, "uid": &actualUID, "resourceVersion": &state.version,
		"deletionTimestamp": &deleting, "labels": &state.labels, "annotations": &state.annotations, "ownerReferences": &owners,
	}) != nil || name != ObservationRegistryName || namespace != ObservationRegistryNamespace || actualUID != uid ||
		!validVersion(state.version) || deleting != nil || len(owners) != 0 ||
		state.labels["app.kubernetes.io/managed-by"] != "Helm" ||
		!dnsSubdomain(state.annotations["meta.helm.sh/release-name"]) ||
		state.annotations["meta.helm.sh/release-namespace"] != ObservationRegistryNamespace {
		return observationConfigMapMetadata{}, ErrInvalidResponse
	}
	return state, nil
}

func observationRegistryConflict(raw []byte) error {
	var apiVersion, kind, status, reason string
	var code int
	var details json.RawMessage
	var name, resource, group string
	if _, err := nativecreate.DecodeObject(raw); err != nil {
		return ErrInvalidResponse
	}
	if readObject(raw, map[string]any{
		"apiVersion": &apiVersion, "kind": &kind, "status": &status, "reason": &reason, "code": &code, "details": &details,
	}) != nil || apiVersion != "v1" || kind != "Status" || status != "Failure" || reason != "Conflict" ||
		code != http.StatusConflict || readObject(details, map[string]any{"name": &name, "kind": &resource, "group": &group}) != nil ||
		name != ObservationRegistryName || resource != "configmaps" || group != "" {
		return ErrInvalidResponse
	}
	return ErrObservationRegistryConflict
}
