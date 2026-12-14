// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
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
	namespacedReader
	commandAnnotation string
}

func NewJobReader(cfg JobConfig) (*JobReader, error) {
	if !validMetadataKey(cfg.CommandMarkerAnnotation) {
		return nil, ErrInvalidConfig
	}
	scope, err := newNamespacedReader(cfg.Config, cfg.NamespaceUID)
	if err != nil {
		return nil, err
	}
	return &JobReader{namespacedReader: scope, commandAnnotation: cfg.CommandMarkerAnnotation}, nil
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

	path := "/apis/batch/v1/namespaces/" + r.namespace + "/jobs/" + query.Name
	raw, err := r.readJSON(ctx, credential, path)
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
	_, err := r.readNamespace(ctx, credential)
	if errors.Is(err, errNamespaceIdentityMismatch) {
		return ErrJobIdentityMismatch
	}
	return err
}
