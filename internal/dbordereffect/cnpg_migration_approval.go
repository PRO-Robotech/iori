// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const cnpgMigrationTargetDomain = "iori/database/cnpg/migration-target/v1"

// CNPGMigrationApprovalSelection makes the expected confirmation explicit.
// The approval authority reads the actual target from its installed owners.
type CNPGMigrationApprovalSelection struct {
	Job               jobledger.Key
	DatabaseOrder     dborderowner.EffectOrder
	RegisteredVersion string
	TargetDigest      string
	DecisionID        string
}

type CNPGMigrationApprovalAuthority struct {
	key   ed25519.PrivateKey
	check access.Authority
	read  ReadCNPGMigrationState
}

func NewCNPGMigrationApprovalAuthority(key ed25519.PrivateKey, check access.Authority, read ReadCNPGMigrationState) (*CNPGMigrationApprovalAuthority, error) {
	if len(key) != ed25519.PrivateKeySize || check == nil || read == nil ||
		bytes.Equal(key[:ed25519.SeedSize], make([]byte, ed25519.SeedSize)) ||
		!bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationApprovalAuthority{key: bytes.Clone(key), check: check, read: read}, nil
}

// CNPGMigrationTargetDigest is the value the human confirmation presents
// after reviewing the exact target it has independently read.
func CNPGMigrationTargetDigest(target CNPGMigrationTarget) (string, error) {
	if !target.valid() {
		return "", dborderowner.ErrInvalid
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return "", dborderowner.ErrUnavailable
	}
	return domainDigest(cnpgMigrationTargetDomain, raw), nil
}

// Approve signs one human confirmation. It separately checks writeSpec on
// the Job's Environment and migrateDatabase on the exact registered database.
// Interactive tokens can omit the active account. Both verified resources
// must still belong to the same account and an explicit scope must match it.
// The signed output carries only public plan coordinates.
func (a *CNPGMigrationApprovalAuthority) Approve(ctx context.Context, actor access.Actor, selection CNPGMigrationApprovalSelection,
) (CNPGMigrationApproval, []byte, error) {
	var empty CNPGMigrationApproval
	if a == nil || a.read == nil || ctx == nil || ctx.Err() != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	user, human := strings.CutPrefix(actor.SubjectID, "user:")
	_, versionOK := databaseidentity.RegistrationTime(selection.RegisteredVersion)
	if !human || !ids.IsValid(user, "usr") || !versionOK || actor.InstallationController || !time.Now().Before(actor.ExpiresAt) ||
		!jwsv1.ValidJTI(selection.DecisionID) || !workloaddelivery.ValidMaterialDigest(selection.TargetDigest) ||
		!jwsv1.ValidEnvironmentID(selection.Job.Address.EnvironmentID) ||
		!jwsv1.ValidID(selection.Job.Address.AccountID) ||
		selection.DatabaseOrder.Key.Scope.Address.AccountID != selection.Job.Address.AccountID ||
		(actor.AccountID != "" && selection.Job.Address.AccountID != actor.AccountID) {
		return empty, nil, dborderowner.ErrDenied
	}
	checks := func(ctx context.Context, db CNPGMigrationDatabase) error {
		allowed, err := a.check.Check(ctx, actor, "iori_environment:"+selection.Job.Address.EnvironmentID, "v_writespec")
		if err != nil || !allowed {
			return migrationHumanDecision(allowed, err)
		}
		allowed, err = dborderowner.CheckDatabaseMigration(ctx, func(ctx context.Context, subject, object, relation string) (bool, error) {
			if subject != actor.SubjectID {
				return false, dborderowner.ErrDenied
			}
			return a.check.Check(ctx, actor, object, relation)
		}, actor.SubjectID, db.SourceID)
		return migrationHumanDecision(allowed, err)
	}
	ctx, cancel := context.WithDeadline(ctx, actor.ExpiresAt)
	defer cancel()
	started := time.Now()
	before, err := a.read(ctx, actor.SubjectID, selection.Job, selection.DatabaseOrder, selection.RegisteredVersion)
	if err != nil {
		return empty, nil, migrationHumanDecision(false, err)
	}
	if !before.fresh(started, time.Now()) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	digest, err := CNPGMigrationTargetDigest(before.Target)
	if err != nil || digest != selection.TargetDigest || selection.Job != before.Target.Job.Key ||
		selection.DatabaseOrder != before.Target.Database.Order || selection.RegisteredVersion != before.Target.Database.RegisteredVersion ||
		before.Target.Job.Key.Address.EnvironmentID == before.Target.Database.Order.Key.Scope.Address.EnvironmentID {
		return empty, nil, dborderowner.ErrDenied
	}
	if err := checks(ctx, before.Target.Database); err != nil {
		return empty, nil, err
	}
	started = time.Now()
	after, err := a.read(ctx, actor.SubjectID, selection.Job, selection.DatabaseOrder, selection.RegisteredVersion)
	if err != nil {
		return empty, nil, migrationHumanDecision(false, err)
	}
	if !after.fresh(started, time.Now()) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	if ctx.Err() != nil || after.Target != before.Target || after.ServerLeafDERSHA256 != before.ServerLeafDERSHA256 ||
		!workloaddelivery.ValidMaterialDigest(after.ServerLeafDERSHA256) {
		return empty, nil, dborderowner.ErrDenied
	}

	issued := time.Now().UTC().Truncate(time.Second)
	expires := issued.Add(MaxCNPGMigrationLoginLifetime)
	for _, until := range []time.Time{actor.ExpiresAt, before.ValidUntil, after.ValidUntil} {
		if until.Before(expires) {
			expires = until.UTC().Truncate(time.Second)
		}
	}
	if !time.Now().Before(expires) {
		return empty, nil, dborderowner.ErrDenied
	}
	approval := CNPGMigrationApproval{Target: after.Target, SubjectID: actor.SubjectID, DecisionID: selection.DecisionID,
		IssuedAt: issued, ExpiresAt: expires}
	message, err := CNPGMigrationApprovalMessage(approval)
	if err != nil {
		return empty, nil, err
	}
	return approval, ed25519.Sign(a.key, message), nil
}

func migrationHumanDecision(allowed bool, err error) error {
	switch {
	case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrNotFound), errors.Is(err, access.ErrUnauthenticated):
		return dborderowner.ErrDenied
	case err != nil:
		return dborderowner.ErrUnavailable
	case !allowed:
		return dborderowner.ErrDenied
	default:
		return nil
	}
}
