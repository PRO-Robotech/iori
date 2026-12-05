// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type jobClaim struct {
	state, key, definition, image, runtime, evidenceRef string
	completedAt                                         *timestamppb.Timestamp
	sourceRevision                                      int64
}

func (e *evaluator) prepareJob(item *work) error {
	input := item.input
	if !oneOf(input.GetState(), "pending", "running", "succeeded", "failed", "unknown") ||
		input.GetRoute() != nil || len(input.GetReadyInstances()) != 0 {
		return invalid(item.field, "fields do not match the observed job kind or state")
	}
	if !opaqueID.MatchString(input.GetRunKey()) || input.GetRunKey() != item.spec.spec.GetRunKey() ||
		input.GetRunDefinitionDigest() != item.spec.fingerprint {
		return invalid(item.field, "job key and definition must match the saved declaration")
	}
	if oneOf(input.GetState(), "succeeded", "failed") {
		claim := currentJobClaim(input)
		if err := e.validateJobClaim(item.field, claim); err != nil {
			return err
		}
		item.job = e.jobItem(item.field, input.GetComponentId(), claim)
	} else if input.ImageDigest != nil || input.RuntimeImageDigest != nil || input.ExecutionEvidenceRef != nil || input.CompletedAt != nil {
		return invalid(item.field, "only a terminal job can supply completion and image evidence")
	}
	if previous := input.GetPreviousResult(); previous != nil {
		field := item.field + "/previousResult"
		claim := previousJobClaim(previous)
		if claim.sourceRevision <= 0 || claim.sourceRevision >= e.report.GetSpecRevision() || claim.key == input.GetRunKey() {
			return invalid(field, "previous result must refer to a different key in an earlier declaration")
		}
		if err := e.validateJobClaim(field, claim); err != nil {
			return err
		}
		item.previous = e.jobItem(field, input.GetComponentId(), claim)
	}
	return nil
}

func currentJobClaim(input *ioriv1.ComponentObservation) jobClaim {
	return jobClaim{
		state: input.GetState(), key: input.GetRunKey(), definition: input.GetRunDefinitionDigest(),
		image: input.GetImageDigest(), runtime: input.GetRuntimeImageDigest(), evidenceRef: input.GetExecutionEvidenceRef(),
		completedAt: input.GetCompletedAt(),
	}
}

func previousJobClaim(input *ioriv1.PreviousJobResult) jobClaim {
	return jobClaim{
		state: input.GetState(), key: input.GetRunKey(), definition: input.GetRunDefinitionDigest(),
		image: input.GetImageDigest(), runtime: input.GetRuntimeImageDigest(), evidenceRef: input.GetExecutionEvidenceRef(),
		completedAt: input.GetCompletedAt(), sourceRevision: input.GetSourceRevision(),
	}
}

func (e *evaluator) validateJobClaim(field string, claim jobClaim) error {
	if !oneOf(claim.state, "succeeded", "failed") || !opaqueID.MatchString(claim.key) || !digest.MatchString(claim.definition) ||
		!digest.MatchString(claim.image) || !digest.MatchString(claim.runtime) || !opaqueID.MatchString(claim.evidenceRef) ||
		!validStamp(claim.completedAt) || claim.completedAt.AsTime().After(e.observedAt) {
		return invalid(field, "terminal job evidence must include a valid key, definition, image pair, completion time and owner record")
	}
	return nil
}

func (e *evaluator) jobItem(field, id string, claim jobClaim) string {
	return e.addItem(ReadItem{
		Kind: KindJob, ComponentID: id, RunKey: claim.key, RunDefinitionDigest: claim.definition,
		ExecutionEvidenceRef: claim.evidenceRef,
	}, field)
}

func (e *evaluator) evaluateJob(ctx context.Context, item work, result *Result) (*ioriv1.ComponentStatus, bool, bool, error) {
	input := item.input
	id := input.GetComponentId()
	status := &ioriv1.ComponentStatus{
		ComponentId: id, Kind: "job", State: input.GetState(), RunKey: proto.String(input.GetRunKey()),
		ExpectedImageDigest: item.spec.imageDigest,
	}
	if item.job != "" {
		record, err := e.verifyJob(ctx, item, item.job, currentJobClaim(input))
		if err != nil {
			return nil, false, false, err
		}
		status.JobCompletedAt = timestamppb.New(record.CompletedAt)
		addImage(status, record.ImageDigest, record.RuntimeImageDigest)
	}
	if item.previous != "" {
		record, err := e.verifyJob(ctx, item, item.previous, previousJobClaim(input.GetPreviousResult()))
		if err != nil {
			return nil, false, false, err
		}
		status.PreviousJobRunKey = proto.String(record.RunKey)
	}
	switch input.GetState() {
	case "succeeded":
		return status, true, false, nil
	case "failed":
		result.addDiagnostic(id, "JOB_FAILED", "verify_job", "job_ledger", "investigate_job_outcome")
		return status, false, true, nil
	case "unknown":
		result.addDiagnostic(id, "JOB_OUTCOME_UNKNOWN", "verify_job", "job_ledger", "investigate_job_outcome")
		return status, false, true, nil
	default:
		return status, false, false, nil
	}
}

func (e *evaluator) verifyJob(ctx context.Context, item work, key string, claim jobClaim) (*Job, error) {
	row := e.rows[key]
	record := row.Job
	field := e.fields[key]
	id := item.input.GetComponentId()
	if record == nil || row.Route != nil || len(row.Instances) != 0 {
		return nil, apierror.Dependency()
	}
	if record.ComponentID != id || record.RunKey != claim.key || record.RunDefinitionDigest != claim.definition ||
		record.ExecutionEvidenceRef != claim.evidenceRef || record.State != claim.state || record.ImageDigest != claim.image ||
		record.RuntimeImageDigest != claim.runtime || !record.CompletedAt.Equal(claim.completedAt.AsTime()) ||
		record.CompletedAt.After(row.MeasuredAt) || record.SourceGeneration <= 0 ||
		record.SourceGeneration > e.report.GetAssignmentGeneration() || record.SourceRevision <= 0 ||
		record.SourceRevision > e.report.GetSpecRevision() ||
		(claim.sourceRevision != 0 && record.SourceRevision != claim.sourceRevision) ||
		!opaqueID.MatchString(record.JobUID) || !ValidRuntimeImage(record.ImageDigest, record.RuntimeImageDigest, record.RuntimeImageVerified) {
		return nil, invalid(field, "job result must match the immutable execution record and image provenance")
	}
	config, err := e.loadConfig(ctx, record.SourceRevision, field)
	if err != nil {
		return nil, err
	}
	component, found := config[id]
	if !found || component.spec.GetKind() != "job" || component.spec.GetRunKey() != record.RunKey ||
		component.fingerprint != record.RunDefinitionDigest || component.imageDigest != record.ImageDigest {
		return nil, invalid(field, "job key, definition and image must match its original saved declaration")
	}
	if record.State == "succeeded" && !MatchesBindings(component.spec.GetBindings(), record.Bindings) {
		return nil, invalid(field, "effect owner did not confirm the original job binding versions")
	}
	return record, nil
}
