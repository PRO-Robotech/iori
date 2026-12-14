// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/distribution/reference"
	"github.com/google/uuid"
)

const (
	JobCommandAnnotation      = "iori.pro-robotech.io/job-command"
	JobKindAnnotation         = "iori.pro-robotech.io/job-kind"
	JobNamespaceUIDAnnotation = "iori.pro-robotech.io/job-namespace-uid"
	JobRetentionFinalizer     = "iori.pro-robotech.io/job-retention"

	JobKindRun   = "run"
	JobKindFence = "fence"
)

var ErrJobSlotEmpty = errors.New("exact Kubernetes Job slot is empty")

// JobArbiterConfig pins a Job owner's namespace lifetime and trusted sentinel
// image. The dedicated credential needs get on the Namespace and get/create on
// its protected Jobs. The installation must enforce the reserved names, owner
// annotations, retention and sentinel shape at admission. It must protect the
// namespace lifetime and prevent removal of occupied names until all admitted
// creates for those names are drained. A client cannot make the Namespace read
// atomic with a native Job create.
type JobArbiterConfig struct {
	Config
	NamespaceUID  UID
	SentinelImage string
}

// JobClaim identifies the exact native name and the two distinct commands
// authorized by the durable reservation to occupy it.
type JobClaim struct {
	Name        string
	RunMarker   string
	FenceMarker string
}

// JobObject is the identity observed at the reserved name. The caller checks
// this UID against its ledger once a UID has been bound.
type JobObject struct {
	UID  UID
	Kind string
}

type JobArbiter struct {
	scope         namespacedReader
	path          string
	sentinelImage string
}

func NewJobArbiter(cfg JobArbiterConfig) (*JobArbiter, error) {
	if _, err := spec.ParseImage(cfg.SentinelImage); err != nil {
		return nil, ErrInvalidConfig
	}
	normalized, err := reference.ParseNormalizedNamed(cfg.SentinelImage)
	if err != nil || normalized.String() != cfg.SentinelImage {
		return nil, ErrInvalidConfig
	}
	scope, err := newNamespacedReader(cfg.Config, cfg.NamespaceUID)
	if err != nil {
		return nil, err
	}
	return &JobArbiter{
		scope: scope, path: "/apis/batch/v1/namespaces/" + scope.namespace + "/jobs",
		sentinelImage: cfg.SentinelImage,
	}, nil
}

// CheckNamespace performs the same pinned active Namespace read used on the
// native effect path. Admission uses it without reading or writing a Job.
func (a *JobArbiter) CheckNamespace(ctx context.Context) error {
	if a == nil || a.scope.http == nil {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
	defer cancel()
	_, err := a.credentialForNamespace(ctx)
	if err == nil && ctx.Err() != nil {
		return unavailable(ctx)
	}
	return err
}

// Read performs a Most Recent GET of the exact batch/v1 Job and checks the
// pinned active Namespace on both sides of the read, including before
// accepting an exact not-found response.
func (a *JobArbiter) Read(ctx context.Context, claim JobClaim) (JobObject, error) {
	return a.read(ctx, claim, nil)
}

// ReadRunTemplate returns the retained template for a previously bound Job UID.
// Both namespace reads and the native run identity precede release of the data.
func (a *JobArbiter) ReadRunTemplate(ctx context.Context, claim JobClaim, uid UID) (json.RawMessage, error) {
	if !visibleASCII(string(uid), 512) {
		return nil, ErrInvalidJobQuery
	}
	var nativeSpec json.RawMessage
	object, err := a.read(ctx, claim, &nativeSpec)
	if err != nil {
		return nil, err
	}
	if object != (JobObject{UID: uid, Kind: JobKindRun}) {
		return nil, ErrJobIdentityMismatch
	}
	var template, metadata json.RawMessage
	var labels podLabels
	if readObject(nativeSpec, map[string]any{"template": &template}) != nil ||
		readObject(template, map[string]any{"metadata": &metadata}) != nil ||
		readObject(metadata, map[string]any{"labels": &labels}) != nil {
		return nil, ErrInvalidResponse
	}
	if !matchesJobPodLabels(labels, claim.Name, uid) {
		return nil, ErrJobIdentityMismatch
	}
	return template, nil
}

func (a *JobArbiter) read(ctx context.Context, claim JobClaim, jobSpec *json.RawMessage) (JobObject, error) {
	if err := a.validate(claim); err != nil {
		return JobObject{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
	defer cancel()
	credential, err := a.credentialForNamespace(ctx)
	if err != nil {
		return JobObject{}, err
	}
	endpoint := a.scope.origin
	endpoint.Path = a.path + "/" + claim.Name
	raw, status, err := readKubernetesJSONResponse(ctx, a.scope.http, endpoint, credential, maxPageBytes, true)
	if err != nil {
		return JobObject{}, err
	}
	var object JobObject
	if status == http.StatusNotFound {
		if !exactJobNotFound(raw, claim.Name) {
			return JobObject{}, ErrInvalidResponse
		}
	} else {
		object, err = a.decodeJob(raw, claim, jobSpec)
		if err != nil {
			return JobObject{}, err
		}
	}
	if err := a.verifyNamespace(ctx, credential); err != nil {
		return JobObject{}, err
	}
	if ctx.Err() != nil {
		return JobObject{}, unavailable(ctx)
	}
	if status == http.StatusNotFound {
		return JobObject{}, ErrJobSlotEmpty
	}
	return object, nil
}

// ValidateRun checks locally whether Create can use the claim and template.
func (a *JobArbiter) ValidateRun(claim JobClaim, template json.RawMessage) error {
	if err := a.validate(claim); err != nil {
		return err
	}
	podSpec, err := jobPodSpec(template)
	if err != nil || !neverRestart(podSpec) {
		return ErrInvalidJobQuery
	}
	return nil
}

// Create sends a single live create using the trusted renderer's PodTemplate.
// A fresh Read resolves the outcome independently of the write response.
func (a *JobArbiter) Create(ctx context.Context, claim JobClaim, template json.RawMessage) error {
	if err := a.ValidateRun(claim, template); err != nil {
		return err
	}
	return a.create(ctx, claim, JobKindRun, template)
}

// InstallFence competes for the exact same name with a suspended sentinel. The
// sentinel also has zero parallelism, a fixed failing command and no token.
func (a *JobArbiter) InstallFence(ctx context.Context, claim JobClaim) error {
	send, err := a.PrepareFence(ctx, claim)
	if err != nil {
		return err
	}
	return send(ctx)
}

// PrepareFence checks the credential and exact Namespace before the owner
// spends its durable permit. The returned function can send at most once.
func (a *JobArbiter) PrepareFence(ctx context.Context, claim JobClaim) (func(context.Context) error, error) {
	send, err := a.prepareFence(ctx, claim)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return send(ctx, "") }, nil
}

// PrepareFenceDispatch prepares a fence CREATE whose Audit-ID comes from the
// originating WAL-confirmed claim. The header is sent on that POST alone.
func (a *JobArbiter) PrepareFenceDispatch(ctx context.Context, claim JobClaim) (func(context.Context, string) error, error) {
	send, err := a.prepareFence(ctx, claim)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, auditID string) error {
		id, err := uuid.Parse(auditID)
		if err != nil || id == uuid.Nil || id.String() != auditID {
			return ErrInvalidJobQuery
		}
		return send(ctx, auditID)
	}, nil
}

func (a *JobArbiter) prepareFence(ctx context.Context, claim JobClaim) (func(context.Context, string) error, error) {
	if err := a.validate(claim); err != nil {
		return nil, err
	}
	return a.prepareCreate(ctx, claim, JobKindFence, a.fenceTemplate())
}

func (a *JobArbiter) validate(claim JobClaim) error {
	if a == nil || a.scope.http == nil {
		return ErrInvalidConfig
	}
	if len(claim.Name) > 63 || !dnsSubdomain(claim.Name) || !visibleASCII(claim.RunMarker, 512) ||
		!visibleASCII(claim.FenceMarker, 512) || claim.RunMarker == claim.FenceMarker {
		return ErrInvalidJobQuery
	}
	return nil
}

func (a *JobArbiter) credentialForNamespace(ctx context.Context) (string, error) {
	credential, err := readCredential(ctx, a.scope.credentials)
	if err != nil {
		return "", err
	}
	if err := a.verifyNamespace(ctx, credential); err != nil {
		return "", err
	}
	return credential, nil
}

func (a *JobArbiter) verifyNamespace(ctx context.Context, credential string) error {
	raw, err := a.scope.readJSON(ctx, credential, a.scope.coreNamespacePath())
	if err != nil {
		return err
	}
	identity, err := decodeCoreIdentity(raw, "Namespace")
	if err != nil {
		return err
	}
	var status json.RawMessage
	var phase string
	if readObject(raw, map[string]any{"status": &status}) != nil ||
		readObject(status, map[string]any{"phase": &phase}) != nil {
		return ErrInvalidResponse
	}
	if identity.name != a.scope.namespace || identity.uid != a.scope.namespaceUID ||
		identity.namespace != "" || identity.deletionTimestamp != nil || phase != "Active" {
		return ErrJobIdentityMismatch
	}
	return nil
}

func exactJobNotFound(raw []byte, wantName string) bool {
	var kind, apiVersion, status, reason string
	var code int
	var details json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &apiVersion, "status": &status, "reason": &reason,
		"code": &code, "details": &details,
	}) != nil || kind != "Status" || apiVersion != "v1" || status != "Failure" ||
		reason != "NotFound" || code != http.StatusNotFound {
		return false
	}
	var name, resource, group string
	return readObject(details, map[string]any{"name": &name, "kind": &resource, "group": &group}) == nil &&
		name == wantName && resource == "jobs" && group == "batch"
}

func (a *JobArbiter) decodeJob(raw []byte, claim JobClaim, jobSpecOut *json.RawMessage) (JobObject, error) {
	job, err := decodeJobObservation(raw, JobCommandAnnotation)
	if err != nil {
		return JobObject{}, err
	}
	if job.Name != claim.Name || job.Namespace != a.scope.namespace || job.DeletionTimestamp != nil ||
		!matchesLabels(job.labels, a.scope.matchLabels) {
		return JobObject{}, ErrJobIdentityMismatch
	}
	var metadata, jobSpec, status json.RawMessage
	if err := readObject(raw, map[string]any{"metadata": &metadata, "spec": &jobSpec, "status": &status}); err != nil {
		return JobObject{}, err
	}
	var annotations podLabels
	var finalizers []string
	var ownerReferences []json.RawMessage
	var generateName string
	if err := readObject(metadata, map[string]any{
		"annotations": &annotations, "finalizers": &finalizers, "ownerReferences": &ownerReferences, "generateName": &generateName,
	}); err != nil {
		return JobObject{}, err
	}
	if annotations[JobNamespaceUIDAnnotation] != string(a.scope.namespaceUID) ||
		!slices.Contains(finalizers, JobRetentionFinalizer) || len(ownerReferences) != 0 || generateName != "" {
		return JobObject{}, ErrJobIdentityMismatch
	}
	kind := annotations[JobKindAnnotation]
	switch kind {
	case JobKindRun:
		if job.commandMarker != claim.RunMarker || job.Suspend == nil || *job.Suspend {
			return JobObject{}, ErrJobIdentityMismatch
		}
	case JobKindFence:
		if job.commandMarker != claim.FenceMarker || job.Suspend == nil || !*job.Suspend ||
			!fenceNeverExecuted(job.JobObservation, status) {
			return JobObject{}, ErrJobIdentityMismatch
		}
	default:
		return JobObject{}, ErrJobIdentityMismatch
	}
	if !a.matchesJobSpec(jobSpec, kind) {
		return JobObject{}, ErrJobIdentityMismatch
	}
	if jobSpecOut != nil {
		*jobSpecOut = jobSpec
	}
	return JobObject{UID: job.UID, Kind: kind}, nil
}

func fenceNeverExecuted(job JobObservation, status json.RawMessage) bool {
	if job.Active != 0 || job.Succeeded != 0 || job.Failed != 0 || job.StartTime != nil || job.CompletionTime != nil {
		return false
	}
	for _, condition := range job.Conditions {
		if condition.Type != "Suspended" || condition.Status != "True" {
			return false
		}
	}
	if len(status) == 0 {
		return true
	}
	var ready, terminating int
	var uncounted json.RawMessage
	var completedIndexes, failedIndexes string
	return readObject(status, map[string]any{
		"ready": &ready, "terminating": &terminating, "uncountedTerminatedPods": &uncounted,
		"completedIndexes": &completedIndexes, "failedIndexes": &failedIndexes,
	}) == nil && ready == 0 && terminating == 0 && emptyJobObject(uncounted) &&
		completedIndexes == "" && failedIndexes == ""
}

func (a *JobArbiter) matchesJobSpec(raw json.RawMessage, kind string) bool {
	var parallelism, completions, backoffLimit *int
	var ttl, failurePolicy, successPolicy, managedBy, template json.RawMessage
	var manualSelector bool
	var mode, replacement string
	if readObject(raw, map[string]any{
		"parallelism": &parallelism, "completions": &completions, "backoffLimit": &backoffLimit,
		"ttlSecondsAfterFinished": &ttl, "podFailurePolicy": &failurePolicy, "successPolicy": &successPolicy,
		"managedBy": &managedBy, "manualSelector": &manualSelector, "completionMode": &mode,
		"podReplacementPolicy": &replacement, "template": &template,
	}) != nil || parallelism == nil || completions == nil || *completions != 1 || backoffLimit == nil ||
		*backoffLimit != 0 || len(ttl) != 0 || len(failurePolicy) != 0 || len(successPolicy) != 0 ||
		len(managedBy) != 0 || manualSelector || mode != "NonIndexed" || replacement != "Failed" {
		return false
	}
	podSpec, err := jobPodSpec(template)
	if err != nil {
		return false
	}
	if kind == JobKindRun {
		return *parallelism == 1 && neverRestart(podSpec)
	}
	return *parallelism == 0 && a.matchesFenceTemplate(template, podSpec)
}

func jobPodSpec(template json.RawMessage) (json.RawMessage, error) {
	if len(template) > maxPageBytes || !utf8.Valid(template) {
		return nil, ErrInvalidResponse
	}
	var spec json.RawMessage
	if err := readObject(template, map[string]any{"spec": &spec}); err != nil {
		return nil, err
	}
	return spec, nil
}

func neverRestart(podSpec json.RawMessage) bool {
	var restart string
	return readObject(podSpec, map[string]any{"restartPolicy": &restart}) == nil && restart == "Never"
}

func (a *JobArbiter) fenceTemplate() json.RawMessage {
	// Only the validated image is variable. The other fields are fixed on both
	// writes and read-back. Explicitly opt out of service environment links.
	image, _ := json.Marshal(a.sentinelImage)
	return json.RawMessage(`{"spec":{"restartPolicy":"Never","automountServiceAccountToken":false,"enableServiceLinks":false,"containers":[{"name":"fence","image":` + string(image) + `,"command":["/bin/false"]}]}}`)
}

func (a *JobArbiter) matchesFenceTemplate(template, podSpec json.RawMessage) bool {
	var metadata json.RawMessage
	var annotations podLabels
	if readObject(template, map[string]any{"metadata": &metadata}) != nil ||
		(len(metadata) != 0 && readObject(metadata, map[string]any{"annotations": &annotations}) != nil) || len(annotations) != 0 {
		return false
	}
	var restart string
	var token, serviceLinks *bool
	var containers []json.RawMessage
	// The native v1.34 API defaults these optional fields on Job PodTemplates.
	var dnsPolicy, scheduler string
	var terminationGracePeriod *int
	var securityContext json.RawMessage
	if readOnlyJobFields(podSpec, map[string]any{
		"restartPolicy": &restart, "automountServiceAccountToken": &token, "enableServiceLinks": &serviceLinks,
		"containers": &containers, "dnsPolicy": &dnsPolicy, "schedulerName": &scheduler,
		"terminationGracePeriodSeconds": &terminationGracePeriod, "securityContext": &securityContext,
	}) != nil || restart != "Never" || token == nil || *token || serviceLinks == nil || *serviceLinks || len(containers) != 1 ||
		(dnsPolicy != "" && dnsPolicy != "ClusterFirst") || (scheduler != "" && scheduler != "default-scheduler") ||
		(terminationGracePeriod != nil && *terminationGracePeriod != 30) || !emptyJobObject(securityContext) {
		return false
	}
	var name, image, imagePullPolicy, terminationPath, terminationPolicy string
	var command []string
	var resources json.RawMessage
	return readOnlyJobFields(containers[0], map[string]any{
		"name": &name, "image": &image, "command": &command, "imagePullPolicy": &imagePullPolicy,
		"terminationMessagePath": &terminationPath, "terminationMessagePolicy": &terminationPolicy, "resources": &resources,
	}) == nil && name == "fence" && image == a.sentinelImage && slices.Equal(command, []string{"/bin/false"}) &&
		(imagePullPolicy == "" || imagePullPolicy == "IfNotPresent") &&
		(terminationPath == "" || terminationPath == "/dev/termination-log") &&
		(terminationPolicy == "" || terminationPolicy == "File") && emptyJobObject(resources)
}

func readOnlyJobFields(raw []byte, fields map[string]any) error {
	return readMembers(raw, func(key string, value json.RawMessage) error {
		field, ok := fields[key]
		if !ok || bytes.Equal(value, []byte("null")) || json.Unmarshal(value, field) != nil {
			return ErrInvalidResponse
		}
		return nil
	})
}

func emptyJobObject(raw json.RawMessage) bool {
	return len(raw) == 0 || readOnlyJobFields(raw, nil) == nil
}

func (a *JobArbiter) create(ctx context.Context, claim JobClaim, kind string, template json.RawMessage) error {
	ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
	defer cancel()
	send, err := a.prepareCreate(ctx, claim, kind, template)
	if err != nil {
		return err
	}
	return send(ctx, "")
}

func (a *JobArbiter) prepareCreate(ctx context.Context, claim JobClaim, kind string, template json.RawMessage) (func(context.Context, string) error, error) {
	marker, parallelism := claim.RunMarker, 1
	if kind == JobKindFence {
		marker, parallelism = claim.FenceMarker, 0
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "batch/v1", "kind": "Job",
		"metadata": map[string]any{
			"name": claim.Name, "namespace": a.scope.namespace, "labels": a.scope.matchLabels,
			"annotations": map[string]string{
				JobCommandAnnotation: marker, JobKindAnnotation: kind, JobNamespaceUIDAnnotation: string(a.scope.namespaceUID),
			},
			"finalizers": []string{JobRetentionFinalizer},
		},
		"spec": map[string]any{
			"suspend": kind == JobKindFence, "parallelism": parallelism, "completions": 1, "backoffLimit": 0,
			"completionMode": "NonIndexed", "podReplacementPolicy": "Failed", "template": template,
		},
	})
	if err != nil || len(body) > maxPageBytes {
		return nil, ErrInvalidJobQuery
	}
	ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
	defer cancel()
	credential, err := a.credentialForNamespace(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := a.scope.origin
	endpoint.Path = a.path
	req, err := http.NewRequest(http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalidConfig
	}
	// Each reserved command has one physical send. Do not offer a replayable
	// body to the transport, use an idempotency header, or follow a redirect.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	var used atomic.Bool
	return func(ctx context.Context, auditID string) error {
		if !used.CompareAndSwap(false, true) {
			return ErrInvalidJobQuery
		}
		if auditID != "" {
			req.Header.Set("Audit-ID", auditID)
		}
		ctx, cancel := context.WithTimeout(ctx, a.scope.timeout)
		defer cancel()
		resp, err := a.scope.http.Do(req.WithContext(ctx))
		if err != nil {
			return unavailable(ctx)
		}
		resp.Body.Close()
		if err := a.verifyNamespace(ctx, credential); err != nil {
			return err
		}
		if ctx.Err() != nil || resp.StatusCode != http.StatusCreated {
			return unavailable(ctx)
		}
		return nil
	}, nil
}
