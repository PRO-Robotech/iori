// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

const (
	NativeJobWebhookConfiguration = "iori-controller-native-create"
	NativeJobWebhookName          = "native-job.iori.pro-robotech.io"
	NativeJobPodWebhookName       = "native-job-pod.iori.pro-robotech.io"
	NativeJobAdmissionPath        = "/validate/native-job"
	NativeJobPodAdmissionPath     = launchadmission.NativeJobValidatePath
	NativeJobPodMutationPath      = launchadmission.NativeJobMutatePath
	NativeJobPodCreator           = launchadmission.NativeJobCreator
)

// JobAdmissionActivation holds public evidence for the narrow durable
// activation publisher. Namespace and creator identify native lifetimes.
type JobAdmissionActivation struct {
	InstallationID, ClusterID string
	Namespace, NamespaceUID   string
	ProfileDigest             string
	CreatorName, CreatorUID   string
}

type NativeJobAdmissionCoverageConfig struct {
	Kubernetes       ProfileIdentityConfig
	InstallationID   string
	ServiceNamespace string
	ServiceName      string
	CABundle         []byte
	CreatorUID       UID
}

type NativeJobAdmissionCoverage struct {
	config NativeJobAdmissionCoverageConfig
	reader *ProfileIdentityReader
}

func NewNativeJobAdmissionCoverage(cfg NativeJobAdmissionCoverageConfig) (*NativeJobAdmissionCoverage, error) {
	if !jwsv1.ValidID(cfg.InstallationID) || !nameform.OK(cfg.ServiceNamespace) || !nameform.OK(cfg.ServiceName) ||
		!jwsv1.ValidJTI(string(cfg.CreatorUID)) || len(cfg.CABundle) > 1<<20 || !publicDeliveryOwnerCA(cfg.CABundle) {
		return nil, ErrInvalidConfig
	}
	reader, err := NewProfileIdentityReader(cfg.Kubernetes)
	if err != nil {
		return nil, err
	}
	cfg.CABundle = bytes.Clone(cfg.CABundle)
	return &NativeJobAdmissionCoverage{config: cfg, reader: reader}, nil
}

// JobAdmissionSnapshot binds a stable activation to the two resource
// versions seen during one pass. Only the durable identity crosses the SQL
// boundary. A change of either revision during a write invalidates the reply.
type JobAdmissionSnapshot struct {
	JobAdmissionActivation
	revision nativeJobWebhooks
}

func (s JobAdmissionSnapshot) Matches(namespace string, uid UID) bool {
	return s.Namespace == namespace && s.NamespaceUID == string(uid) &&
		s.revision.validating.uid != "" && s.revision.mutating.uid != "" &&
		s.revision.validating.version != "" && s.revision.mutating.version != ""
}

// Confirm rechecks the fail-closed hooks and the exact active tenant
// Namespace and Kubernetes Job controller lifetimes.
func (c *NativeJobAdmissionCoverage) Confirm(ctx context.Context, namespace string, namespaceUID UID) (JobAdmissionSnapshot, error) {
	var empty JobAdmissionSnapshot
	if c == nil || ctx == nil || !ids.IsValid(namespace, "acc") || !jwsv1.ValidJTI(string(namespaceUID)) || namespaceUID == c.config.CreatorUID {
		return empty, ErrInvalidConfig
	}
	r := c.reader
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return empty, err
	}
	before, err := c.readWebhooks(ctx, credential)
	if err != nil {
		return empty, err
	}
	checks := []struct {
		path string
		want profileIdentityResource
	}{
		{"/api/v1/namespaces/" + namespace, profileIdentityResource{kind: "Namespace", resource: "namespaces", name: namespace, uid: namespaceUID}},
		{"/api/v1/namespaces/kube-system/serviceaccounts/job-controller", profileIdentityResource{kind: "ServiceAccount", resource: "serviceaccounts", namespace: "kube-system", name: "job-controller", uid: c.config.CreatorUID}},
		{"/api/v1/namespaces/" + namespace, profileIdentityResource{kind: "Namespace", resource: "namespaces", name: namespace, uid: namespaceUID}},
	}
	for _, check := range checks {
		if _, err := r.checkResource(ctx, credential, check.path, check.want); err != nil {
			return empty, err
		}
	}
	after, err := c.readWebhooks(ctx, credential)
	if err != nil {
		return empty, err
	}
	if before != after || ctx.Err() != nil {
		return empty, ErrProfileIdentityMismatch
	}
	digestData := "iori/job-admission-profile/v1\x00" + before.validating.digest + "\x00" + before.mutating.digest
	return JobAdmissionSnapshot{revision: before, JobAdmissionActivation: JobAdmissionActivation{InstallationID: c.config.InstallationID, ClusterID: r.clusterID,
		Namespace: namespace, NamespaceUID: string(namespaceUID), ProfileDigest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(digestData))),
		CreatorName: NativeJobPodCreator, CreatorUID: string(c.config.CreatorUID)}}, nil
}

type nativeJobWebhookRevision struct {
	uid     UID
	version ResourceVersion
	digest  string
}

type nativeJobWebhooks struct{ validating, mutating nativeJobWebhookRevision }

func (c *NativeJobAdmissionCoverage) readWebhooks(ctx context.Context, credential string) (nativeJobWebhooks, error) {
	job, pod := c.expectedHooks()
	validating, err := c.readWebhook(ctx, credential, "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", []nativeJobWebhook{job, pod})
	if err != nil {
		return nativeJobWebhooks{}, err
	}
	mutating, err := c.readWebhook(ctx, credential, "mutatingwebhookconfigurations", "MutatingWebhookConfiguration", []nativeJobWebhook{c.expectedMutation()})
	if err != nil {
		return nativeJobWebhooks{}, err
	}
	if mutating.uid == validating.uid {
		return nativeJobWebhooks{}, ErrProfileIdentityMismatch
	}
	return nativeJobWebhooks{validating: validating, mutating: mutating}, nil
}

func (c *NativeJobAdmissionCoverage) readWebhook(ctx context.Context, credential, resource, expectedKind string,
	expected []nativeJobWebhook,
) (nativeJobWebhookRevision, error) {
	var found nativeJobWebhookRevision
	endpoint := c.reader.origin
	endpoint.Path = "/apis/admissionregistration.k8s.io/v1/" + resource + "/" + NativeJobWebhookConfiguration
	raw, _, err := readKubernetesJSONResponse(ctx, c.reader.http, endpoint, credential, maxPageBytes, false)
	if err != nil {
		return found, err
	}
	var kind, version, name, namespace string
	var metadata json.RawMessage
	var hooks []json.RawMessage
	var deleted *time.Time
	if readObject(raw, map[string]any{"kind": &kind, "apiVersion": &version, "metadata": &metadata, "webhooks": &hooks}) != nil ||
		kind != expectedKind || version != "admissionregistration.k8s.io/v1" || len(hooks) < len(expected) ||
		readObject(metadata, map[string]any{"name": &name, "namespace": &namespace, "uid": &found.uid,
			"resourceVersion": &found.version, "deletionTimestamp": &deleted}) != nil || name != NativeJobWebhookConfiguration ||
		namespace != "" || deleted != nil || !jwsv1.ValidJTI(string(found.uid)) || !validVersion(found.version) {
		return nativeJobWebhookRevision{}, ErrProfileIdentityMismatch
	}
	found.digest, err = confirmNativeJobWebhookRules(hooks, expected, found.uid)
	if err != nil || ctx.Err() != nil {
		return nativeJobWebhookRevision{}, ErrProfileIdentityMismatch
	}
	return found, nil
}
