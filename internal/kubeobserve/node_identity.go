// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"net/http"
	"net/url"
)

// ReadNodeUID observes the current identity of a cluster-scoped Node through
// the installation's pinned Kubernetes API. The credential needs GET access
// to the requested Node.
func (r *InstallationWorkloadFenceReader) ReadNodeUID(ctx context.Context, name string) (UID, error) {
	if r == nil || r.identity == nil || r.identity.http == nil || ctx == nil || !dnsSubdomain(name) {
		return "", ErrInvalidConfig
	}
	identity := r.identity
	ctx, cancel := context.WithTimeout(ctx, identity.timeout)
	defer cancel()
	credential, err := readCredential(ctx, identity.credentials)
	if err != nil {
		return "", err
	}
	return readNodeUID(ctx, identity.http, identity.origin, credential, name)
}

func readNodeUID(ctx context.Context, client *http.Client, endpoint url.URL, credential, name string) (UID, error) {
	endpoint.Path = "/api/v1/nodes/" + name
	raw, _, err := readKubernetesJSON(ctx, client, endpoint, credential, maxPageBytes)
	if err != nil {
		return "", err
	}
	node, err := decodeCoreIdentity(raw, "Node")
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", unavailable(ctx)
	}
	if node.name != name || node.namespace != "" || node.deletionTimestamp != nil {
		return "", ErrPodProvenanceMismatch
	}
	return node.uid, nil
}
