// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
)

// NativeAdmissionConfig configures the separate holder of the admission key.
// Authorize checks current provider policy for the exact typed decision.
// Targets is the authority's own bound reader of the Iori declaration.
type NativeAdmissionConfig struct {
	Settings dborderproof.Settings
	// ControllerHomeAccountID and InstallationWorkload pin the same installed
	// target as the writer, using this authority's own authenticated reader.
	ControllerHomeAccountID string
	InstallationWorkload    InstallationWorkloadTarget
	Targets                 TargetReader
	Key                     dborderproof.SigningKey
	Authorize               dborderproof.Check[dborderowner.Admission]
}

type nativeAdmissionAuthority struct{ signer *dborderproof.Signer }

// NewNativeAdmissionAuthority authorizes the order and checks the current Iori
// declaration before issuing the existing admission proof. The registry must
// still verify the proof and check the admission independently before writing.
func NewNativeAdmissionAuthority(cfg NativeAdmissionConfig) (AdmissionAuthority, error) {
	targets, authorize := cfg.Targets, cfg.Authorize
	if targets == nil || authorize == nil {
		return nil, dborderowner.ErrInvalid
	}
	controller, serviceAccount := strings.CutPrefix(cfg.Settings.ControllerSubjectID, "service_account:")
	if !serviceAccount {
		return nil, dborderowner.ErrDenied
	}
	target, err := bindOrderTarget(targets, cfg.Settings.Scope, controller, cfg.ControllerHomeAccountID, cfg.InstallationWorkload)
	if err != nil {
		return nil, err
	}
	check := func(ctx context.Context, fact dborderowner.Admission) (bool, time.Time, error) {
		allowed, until, err := authorize(ctx, fact)
		if err != nil || !allowed || ctx.Err() != nil || !time.Now().Before(until) {
			return allowed, until, err
		}
		ctx, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		orders, err := target.discover(ctx)
		if errors.Is(err, dborderowner.ErrDenied) {
			return false, time.Time{}, nil
		}
		return slices.Contains(orders, sourceOrder(fact)), until, err
	}
	signer, err := dborderproof.NewSigner(cfg.Settings, dborderproof.AdmissionRole, cfg.Key, dborderproof.Checks{Admission: check})
	if err != nil {
		return nil, err
	}
	return &nativeAdmissionAuthority{signer: signer}, nil
}

func (a *nativeAdmissionAuthority) Admit(ctx context.Context, source SourceOrder) (dborderowner.Admission, []byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return dborderowner.Admission{}, nil, dborderowner.ErrUnavailable
	}
	// The decision identifies this issuance, while the JWS has its own jti.
	// Only a WAL-confirmed admission supplies the IDs used by physical effects.
	attempt, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.Admission{}, nil, dborderowner.ErrUnavailable
	}
	decision, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.Admission{}, nil, dborderowner.ErrUnavailable
	}
	fact := dborderowner.Admission{
		Key: source.Key, Class: source.Class, AttemptID: attempt.String(), DecisionID: decision.String(),
		ControllerSubjectID: source.ControllerSubjectID, AssignmentGeneration: source.AssignmentGeneration, SpecRevision: source.SpecRevision,
		SpecDigest: source.SpecDigest, ProtectedTargetsDigest: source.ProtectedTargetsDigest,
	}
	proof, err := a.signer.SignAdmission(ctx, fact)
	if err != nil {
		return dborderowner.Admission{}, nil, err
	}
	return fact, proof, nil
}
