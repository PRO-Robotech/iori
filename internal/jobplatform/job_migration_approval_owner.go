// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type JobMigrationApprovalStore interface {
	PutJobMigrationApproval(context.Context, workloadplans.JobMigrationApprovalTarget, workloadplans.JobMigrationApprovalEvidence) error
	ReadJobMigrationApproval(context.Context, workloadplans.JobMigrationApprovalTarget) (workloadplans.JobMigrationApprovalEvidence, error)
}

func (cfg InstalledJobPlanOwnerConfig) jobMigrationApprovalOperation(write bool) planOperation {
	return func(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
		var message jobMigrationApprovalPut
		if write {
			if !decodeExactPlanInput(raw, &message) {
				return nil, jobledger.ErrInvalid
			}
		} else if !decodeExactPlanInput(raw, &message.Target) {
			return nil, jobledger.ErrInvalid
		}
		deadline, ok := parseUTC(message.Target.ExpiresAt)
		now := time.Now()
		if !ok || !now.Before(deadline) || deadline.Sub(now) > jobMigrationMaxRequestWindow {
			return nil, jobledger.ErrDenied
		}
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		target := message.Target.target()
		gate, key := target.Selection.Gate, target.Selection.Key
		selection, err := installedJobRunSelection(gate, key, target.DefinitionDigest)
		if err != nil {
			return nil, err
		}
		bindings, err := cfg.resolveJobPlanScope(ctx, selection)
		if err != nil {
			return nil, err
		}
		before, err := currentJobMigration(ctx, bindings.Definitions, target)
		if err != nil {
			return nil, err
		}
		evidence := message.Evidence.evidence()
		var expires time.Time
		if write {
			expires, err = before.checkEvidence(target, evidence)
			if err != nil {
				return nil, err
			}
			writeCtx, cancel := context.WithDeadline(ctx, expires)
			defer cancel()
			err = cfg.MigrationApprovals.PutJobMigrationApproval(writeCtx, target, evidence)
			if errors.Is(err, workloadplans.ErrJobMigrationApprovalConflict) {
				// Only the same human, decision and target can recover the
				// original evidence. Never overwrite a concurrent decision.
				saved, readErr := cfg.MigrationApprovals.ReadJobMigrationApproval(writeCtx, target)
				switch {
				case errors.Is(readErr, workloadplans.ErrJobMigrationApprovalNotFound):
					return nil, err
				case readErr != nil:
					return nil, readErr
				}
				if err := checkMigrationDecision(target, evidence, saved); err != nil {
					return nil, err
				}
				evidence = saved
				expires, err = before.checkEvidence(target, evidence)
			}
		} else {
			evidence, err = cfg.MigrationApprovals.ReadJobMigrationApproval(ctx, target)
			if err == nil {
				expires, err = before.checkEvidence(target, evidence)
			}
		}
		if err != nil && (write || !errors.Is(err, workloadplans.ErrJobMigrationApprovalNotFound)) {
			return nil, err
		}
		after, currentErr := currentJobMigration(ctx, bindings.Definitions, target)
		if currentErr != nil {
			return nil, currentErr
		}
		if before != after {
			return nil, jobledger.ErrStale
		}
		if !expires.IsZero() && !time.Now().Before(expires) {
			return nil, workloadplans.ErrJobMigrationApprovalExpired
		}
		if ctx.Err() != nil {
			return nil, jobledger.ErrUnavailable
		}
		if err != nil {
			return nil, err
		}
		return json.Marshal(wireJobMigrationApproval(evidence))
	}
}

type jobMigrationDeclaration struct {
	snapshot          snapshotWire
	imageDigest       string
	dbEnvironment     string
	dbRequest         string
	registeredVersion string
}

func currentJobMigration(ctx context.Context, definitions JobDefinitionReader, target workloadplans.JobMigrationApprovalTarget,
) (jobMigrationDeclaration, error) {
	var empty jobMigrationDeclaration
	if ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	gate, key := target.Selection.Gate, target.Selection.Key
	query, err := definitions.ReadJobDefinition(ctx, gate, key, target.DefinitionDigest)
	if err != nil {
		return empty, err
	}
	input, imageRef, ok := makePlanInput(query)
	if !ok || query.Gate != gate || query.Key != key || query.DefinitionDigest != target.DefinitionDigest {
		return empty, jobledger.ErrStale
	}
	components := query.Current.GetSpec().GetComponents()
	if len(components) != 1 {
		return empty, jobledger.ErrDenied
	}
	migration := components[0].GetDatabaseMigration()
	if migration == nil || migration.GetEnvironmentId() == key.Address.EnvironmentID {
		return empty, jobledger.ErrDenied
	}
	image, err := spec.ParseImage(imageRef)
	if err != nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	return jobMigrationDeclaration{snapshot: input.Snapshot, imageDigest: image.Digest,
		dbEnvironment: migration.GetEnvironmentId(), dbRequest: migration.GetRequestId(), registeredVersion: migration.GetRegisteredVersion()}, nil
}

func (d jobMigrationDeclaration) checkEvidence(target workloadplans.JobMigrationApprovalTarget,
	evidence workloadplans.JobMigrationApprovalEvidence,
) (time.Time, error) {
	approval, err := decodeJobMigrationApproval(target, evidence)
	if err != nil {
		return time.Time{}, err
	}
	job := approval.Target.Job
	db := approval.Target.Database.Order.Key
	if job.SpecDigest != d.snapshot.SpecDigest || job.ImageDigest != d.imageDigest ||
		db.Scope.Address.EnvironmentID != d.dbEnvironment || db.RequestID != d.dbRequest ||
		approval.Target.Database.RegisteredVersion != d.registeredVersion {
		return time.Time{}, jobledger.ErrDenied
	}
	return approval.ExpiresAt, nil
}
