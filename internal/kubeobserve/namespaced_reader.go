// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

var errNamespaceIdentityMismatch = errors.New("Kubernetes namespace identity mismatch")

type namespacedReader struct {
	origin       url.URL
	http         *http.Client
	namespace    string
	namespaceUID UID
	matchLabels  map[string]string
	credentials  CredentialProvider
	timeout      time.Duration
}

func newNamespacedReader(cfg Config, namespaceUID UID) (namespacedReader, error) {
	if _, ok := equalitySelector(cfg.MatchLabels); !ok || !visibleASCII(string(namespaceUID), 512) {
		return namespacedReader{}, ErrInvalidConfig
	}
	origin, client, err := newKubernetesClient(cfg)
	if err != nil {
		return namespacedReader{}, err
	}
	return namespacedReader{
		origin: origin, http: client, namespace: cfg.Namespace, namespaceUID: namespaceUID,
		matchLabels: maps.Clone(cfg.MatchLabels), credentials: cfg.Credentials, timeout: cfg.Timeout,
	}, nil
}

func (r *namespacedReader) coreNamespacePath() string {
	return "/api/v1/namespaces/" + r.namespace
}

func (r *namespacedReader) readJSON(ctx context.Context, credential, path string) ([]byte, error) {
	endpoint := r.origin
	endpoint.Path = path
	raw, _, err := readKubernetesJSON(ctx, r.http, endpoint, credential, maxPageBytes)
	return raw, err
}

func (r *namespacedReader) readNamespace(ctx context.Context, credential string) (coreIdentity, error) {
	namespace, err := r.readCoreIdentity(ctx, credential, r.coreNamespacePath(), "Namespace")
	if err != nil {
		return coreIdentity{}, err
	}
	if namespace.name != r.namespace || namespace.uid != r.namespaceUID || namespace.namespace != "" {
		return coreIdentity{}, errNamespaceIdentityMismatch
	}
	return namespace, nil
}

type coreIdentity struct {
	name              string
	namespace         string
	uid               UID
	deletionTimestamp *time.Time
}

func (r *namespacedReader) readCoreIdentity(ctx context.Context, credential, path, expectedKind string) (coreIdentity, error) {
	raw, err := r.readJSON(ctx, credential, path)
	if err != nil {
		return coreIdentity{}, err
	}
	return decodeCoreIdentity(raw, expectedKind)
}

func decodeCoreIdentity(raw []byte, expectedKind string) (coreIdentity, error) {
	var kind, version string
	var metadata json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata,
	}) != nil || kind != expectedKind || version != "v1" {
		return coreIdentity{}, ErrInvalidResponse
	}
	var identity coreIdentity
	var versionOfObject ResourceVersion
	if err := readObject(metadata, map[string]any{
		"name": &identity.name, "namespace": &identity.namespace, "uid": &identity.uid,
		"resourceVersion": &versionOfObject, "deletionTimestamp": &identity.deletionTimestamp,
	}); err != nil || !dnsSubdomain(identity.name) ||
		(identity.namespace != "" && !nameform.OK(identity.namespace)) ||
		!visibleASCII(string(identity.uid), 512) || !validVersion(versionOfObject) {
		return coreIdentity{}, ErrInvalidResponse
	}
	return identity, nil
}
