// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbmigrationapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Source reads accepted installation state for the exact supplied Environment.
type Source interface {
	ReadInstallationJobTarget(context.Context, service.VaultWorkloadInstallation, store.Address) (*ioriv1.ControllerTarget, error)
	ReadMigrationDatabaseBasis(context.Context, store.Address, string) (dborderstatus.Basis, error)
}

type Authority struct {
	cfg    Config
	auth   access.Authority
	source Source
	public ed25519.PublicKey
}

// New binds human approval to the installed Job and database authorities.
func New(cfg *Config, auth access.Authority, source Source) (*Authority, error) {
	if cfg == nil || auth == nil || source == nil || cfg.ReadDatabase == nil || cfg.PutApproval == nil || cfg.StateReader == nil ||
		!jwsv1.ValidID(cfg.InstallationID) || !jwsv1.ValidID(cfg.ClusterID) || !jwsv1.ValidID(cfg.OwnerID) || cfg.Audience == "" ||
		cfg.Installation.TargetID != "native-jobs" || cfg.Installation.JobTargetID != "" ||
		!ids.IsValid(cfg.Installation.ControllerHomeAccountID, "acc") || !ids.IsValid(cfg.Installation.ControllerSubjectID, "sva") ||
		len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, apierror.Dependency()
	}
	key := ed25519.PrivateKey(bytes.Clone(cfg.SigningKey))
	if [ed25519.SeedSize]byte(key[:ed25519.SeedSize]) == ([ed25519.SeedSize]byte{}) {
		clear(key)
		return nil, apierror.Dependency()
	}
	reproduced := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(reproduced)
	if !key.Equal(reproduced) {
		clear(key)
		return nil, apierror.Dependency()
	}
	a := &Authority{cfg: *cfg, auth: auth, source: source, public: key.Public().(ed25519.PublicKey)}
	a.cfg.SigningKey = key
	return a, nil
}

func (a *Authority) Preview(ctx context.Context, actor access.Actor, address store.Address) (*ioriv1.DatabaseMigrationPreview, error) {
	if err := a.admit(ctx, actor, address); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancel()
	view, err := a.inspect(ctx, actor, address)
	if err != nil {
		return nil, publicError(err)
	}
	read, err := a.currentState(actor.SubjectID, view)
	if err != nil {
		return nil, publicError(err)
	}
	db, job := view.target.Database, view.target.Job
	fact, err := read(ctx, actor.SubjectID, job.Key, db.Order, db.RegisteredVersion)
	if err != nil {
		return nil, publicError(err)
	}
	ctx, cancel = context.WithDeadline(ctx, fact.FreshUntil)
	defer cancel()
	if err := a.recheck(ctx, actor, view); err != nil {
		return nil, publicError(err)
	}
	return &ioriv1.DatabaseMigrationPreview{
		EnvironmentId: address.EnvironmentID, ComponentId: job.Key.ComponentID, RunKey: job.Key.RunKey,
		Revision: job.Gate.Pair.Revision, SpecDigest: job.SpecDigest, ImageDigest: job.ImageDigest,
		DatabaseEnvironmentId: db.Order.Key.Scope.Address.EnvironmentID, RequestId: db.Order.Key.RequestID,
		SourceId: db.SourceID, RegisteredVersion: db.RegisteredVersion, TargetDigest: view.digest,
	}, nil
}

func (a *Authority) Approve(ctx context.Context, actor access.Actor, address store.Address, targetDigest, decisionID string) (*ioriv1.DatabaseMigrationApproval, error) {
	if err := a.admit(ctx, actor, address); err != nil {
		return nil, err
	}
	if !jwsv1.ValidJTI(decisionID) {
		return nil, apierror.Forbidden()
	}
	if !workloaddelivery.ValidMaterialDigest(targetDigest) {
		return nil, targetConflict()
	}
	ctx, cancel := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancel()
	view, err := a.inspect(ctx, actor, address)
	if err != nil {
		return nil, publicError(err)
	}
	if view.digest != targetDigest {
		return nil, targetConflict()
	}
	read, err := a.currentState(actor.SubjectID, view)
	if err != nil {
		return nil, publicError(err)
	}
	// The signing authority seals its own fresh reads. Keep the precise error
	// from the scoped reader so a changed target is reported as a conflict.
	var stateErr error
	signer, err := dbordereffect.NewCNPGMigrationApprovalAuthority(a.cfg.SigningKey, a.auth,
		func(ctx context.Context, subject string, job jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
			fact, err := read(ctx, subject, job, order, version)
			stateErr = err
			return fact, err
		})
	if err != nil {
		return nil, apierror.Dependency()
	}
	db, job := view.target.Database, view.target.Job
	approval, signature, err := signer.Approve(ctx, actor, dbordereffect.CNPGMigrationApprovalSelection{
		Job: job.Key, DatabaseOrder: db.Order, RegisteredVersion: db.RegisteredVersion, TargetDigest: targetDigest, DecisionID: decisionID,
	})
	if err != nil {
		if stateErr != nil {
			return nil, publicError(stateErr)
		}
		return nil, publicError(err)
	}
	selection, raw, err := dbordereffect.EncodeCNPGMigrationApprovalReceipt(approval, signature)
	if err != nil {
		return nil, apierror.Dependency()
	}
	target := workloadplans.JobMigrationApprovalTarget{
		Selection: workloadplans.JobPlanSelection{Gate: job.Gate, Key: job.Key}, DefinitionDigest: job.DefinitionDigest,
	}
	saved, err := a.cfg.PutApproval(ctx, target, workloadplans.JobMigrationApprovalEvidence{Selection: selection, Receipt: raw})
	if err != nil {
		return nil, publicError(err)
	}
	committed, err := a.confirmReceipt(approval, saved)
	if err != nil {
		return nil, err
	}
	ctx, cancel = context.WithDeadline(ctx, committed.ExpiresAt)
	defer cancel()
	err = a.recheck(ctx, actor, view)
	if !time.Now().Before(committed.ExpiresAt) {
		return nil, targetConflict()
	}
	if err != nil {
		return nil, publicError(err)
	}
	return &ioriv1.DatabaseMigrationApproval{EnvironmentId: address.EnvironmentID, TargetDigest: targetDigest,
		DecisionId: committed.DecisionID, IssuedAt: committed.IssuedAt.UTC().Format(time.RFC3339),
		ExpiresAt: committed.ExpiresAt.UTC().Format(time.RFC3339)}, nil
}

func (a *Authority) confirmReceipt(expected dbordereffect.CNPGMigrationApproval,
	saved workloadplans.JobMigrationApprovalEvidence,
) (dbordereffect.CNPGMigrationApproval, error) {
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(saved.Selection, saved.Receipt)
	if err != nil {
		return dbordereffect.CNPGMigrationApproval{}, apierror.Dependency()
	}
	approval := receipt.Approval
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil || !ed25519.Verify(a.public, message, receipt.Signature) {
		return dbordereffect.CNPGMigrationApproval{}, apierror.Dependency()
	}
	if approval.Target != expected.Target || approval.SubjectID != expected.SubjectID || approval.DecisionID != expected.DecisionID {
		return dbordereffect.CNPGMigrationApproval{}, approvalConflict()
	}
	now := time.Now()
	if now.Before(approval.IssuedAt) {
		return dbordereffect.CNPGMigrationApproval{}, apierror.Dependency()
	}
	if !now.Before(approval.ExpiresAt) {
		return dbordereffect.CNPGMigrationApproval{}, targetConflict()
	}
	return approval, nil
}

func (a *Authority) admit(ctx context.Context, actor access.Actor, address store.Address) error {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return apierror.Dependency()
	}
	user, human := strings.CutPrefix(actor.SubjectID, "user:")
	if !human || !ids.IsValid(user, "usr") || actor.InstallationController || !time.Now().Before(actor.ExpiresAt) ||
		(actor.AccountID != "" && actor.AccountID != address.AccountID) || address.AccountID == a.cfg.Installation.ControllerHomeAccountID ||
		!ids.IsValid(address.AccountID, "acc") || !ids.IsValid(address.ProjectID, "prj") ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return apierror.Forbidden()
	}
	return nil
}

func (a *Authority) checkJob(ctx context.Context, actor access.Actor, environment string) error {
	allowed, err := a.auth.Check(ctx, actor, "iori_environment:"+environment, "v_writespec")
	return checkDecision(ctx, allowed, err)
}

func (a *Authority) checkDatabase(ctx context.Context, actor access.Actor, source string) error {
	allowed, err := dborderowner.CheckDatabaseMigration(ctx, func(ctx context.Context, subject, object, relation string) (bool, error) {
		if subject != actor.SubjectID {
			return false, nil
		}
		return a.auth.Check(ctx, actor, object, relation)
	}, actor.SubjectID, source)
	return checkDecision(ctx, allowed, err)
}

func (a *Authority) recheck(ctx context.Context, actor access.Actor, view migrationView) error {
	if err := a.checkJob(ctx, actor, view.target.Job.Key.Address.EnvironmentID); err != nil {
		return err
	}
	return a.checkDatabase(ctx, actor, view.target.Database.SourceID)
}

func checkDecision(ctx context.Context, allowed bool, err error) error {
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if !allowed {
		return dborderowner.ErrDenied
	}
	return nil
}

func publicError(err error) error {
	switch {
	case errors.Is(err, workloadplans.ErrJobMigrationApprovalExpired), errors.Is(err, jobledger.ErrStale),
		errors.Is(err, store.ErrRevisionConflict), errors.Is(err, store.ErrNotFound), errors.Is(err, dborderowner.ErrNotFound),
		status.Code(err) == codes.NotFound, status.Code(err) == codes.Aborted:
		return targetConflict()
	case errors.Is(err, jobledger.ErrConflict), errors.Is(err, store.ErrIdempotencyConflict):
		return approvalConflict()
	case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, jobledger.ErrDenied), errors.Is(err, access.ErrUnauthenticated),
		status.Code(err) == codes.PermissionDenied, status.Code(err) == codes.Unauthenticated:
		return apierror.Forbidden()
	default:
		return apierror.Dependency()
	}
}

func targetConflict() error {
	return apierror.Detail(codes.Aborted, "SPEC_CONFLICT", "migration target is no longer current", "reread_target", false)
}

func approvalConflict() error {
	return apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT", "migration approval refers to another decision", "use_new_key", false)
}
