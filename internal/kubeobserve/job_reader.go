// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalidJobQuery     = errors.New("invalid expected Kubernetes Job identity")
	ErrJobIdentityMismatch = fmt.Errorf("%w: Job or namespace identity mismatch", ErrUnavailable)
)

// JobConfig pins the Kubernetes API, namespace identity, scope labels and
// existing command annotation used by the external Job owner. Credentials need
// get access to the exact Namespace and to Jobs in that namespace.
type JobConfig struct {
	Config
	NamespaceUID            UID
	CommandMarkerAnnotation string
}

// JobQuery carries the expected object identity and command marker from the
// external owner's ledger. A reservation without a bound UID is insufficient.
type JobQuery struct {
	Name          string
	UID           UID
	CommandMarker string
}

type JobReader struct {
	origin            url.URL
	http              *http.Client
	namespace         string
	namespaceUID      UID
	matchLabels       map[string]string
	commandAnnotation string
	credentials       CredentialProvider
	timeout           time.Duration
}

func NewJobReader(cfg JobConfig) (*JobReader, error) {
	if !visibleASCII(string(cfg.NamespaceUID), 512) || !validMetadataKey(cfg.CommandMarkerAnnotation) {
		return nil, ErrInvalidConfig
	}
	if _, ok := equalitySelector(cfg.MatchLabels); !ok {
		return nil, ErrInvalidConfig
	}
	origin, client, err := newKubernetesClient(cfg.Config)
	if err != nil {
		return nil, err
	}
	return &JobReader{
		origin: origin, http: client, namespace: cfg.Namespace, namespaceUID: cfg.NamespaceUID, matchLabels: maps.Clone(cfg.MatchLabels),
		commandAnnotation: cfg.CommandMarkerAnnotation, credentials: cfg.Credentials, timeout: cfg.Timeout,
	}, nil
}

// Get reads the exact batch/v1 Job and brackets it with Most Recent reads of
// the pinned Namespace. A namespace recreation or missing object leaves the
// external owner without a native observation.
func (r *JobReader) Get(ctx context.Context, query JobQuery) (JobObservation, error) {
	if r == nil || r.http == nil {
		return JobObservation{}, ErrInvalidConfig
	}
	if !dnsSubdomain(query.Name) || !visibleASCII(string(query.UID), 512) ||
		query.CommandMarker == "" || len(query.CommandMarker) > maxPageBytes || !utf8.ValidString(query.CommandMarker) {
		return JobObservation{}, ErrInvalidJobQuery
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return JobObservation{}, err
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return JobObservation{}, err
	}

	endpoint := r.origin
	endpoint.Path = "/apis/batch/v1/namespaces/" + r.namespace + "/jobs/" + query.Name
	raw, _, err := readKubernetesJSON(ctx, r.http, endpoint, credential, maxPageBytes)
	if err != nil {
		return JobObservation{}, err
	}
	job, err := decodeJobObservation(raw, r.commandAnnotation)
	if err != nil {
		return JobObservation{}, err
	}
	if job.Name != query.Name || job.Namespace != r.namespace || job.UID != query.UID ||
		job.commandMarker != query.CommandMarker || !matchesLabels(job.labels, r.matchLabels) {
		return JobObservation{}, ErrJobIdentityMismatch
	}
	if err := r.verifyNamespace(ctx, credential); err != nil {
		return JobObservation{}, err
	}
	if ctx.Err() != nil {
		return JobObservation{}, unavailable(ctx)
	}
	job.NamespaceUID = r.namespaceUID
	return job.JobObservation, nil
}

func (r *JobReader) verifyNamespace(ctx context.Context, credential string) error {
	endpoint := r.origin
	endpoint.Path = "/api/v1/namespaces/" + r.namespace
	raw, _, err := readKubernetesJSON(ctx, r.http, endpoint, credential, maxPageBytes)
	if err != nil {
		return err
	}
	namespace, err := decodeNamespaceIdentity(raw)
	if err != nil {
		return err
	}
	if namespace.name != r.namespace || namespace.uid != r.namespaceUID {
		return ErrJobIdentityMismatch
	}
	return nil
}
