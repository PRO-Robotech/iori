// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ReadCNPGQualificationProfile reads the live, active profile from an
// independently enrolled native observer. The read takes no order inputs.
type ReadCNPGQualificationProfile func(context.Context) (dbordereffect.CNPGOrderPlanProfile, error)

type CNPGQualificationStateConfig struct {
	Namespace    dbordereffect.NamespaceTarget
	ControllerID string
	// ControllerHomeAccountID and InstallationWorkload pin the installed
	// target for cross-Account discovery by the separate qualifier.
	ControllerHomeAccountID string
	InstallationWorkload    InstallationWorkloadTarget
	Targets                 TargetReader
	ReadProfile             ReadCNPGQualificationProfile
	ReadServerTLSSecretUID  func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder) (string, error)
	// The issuer receives a signed observation bound to its current SQL
	// result. Only the controller can read native metadata or frozen plans.
	PublishedServerTLS func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder, dborderowner.QualificationOrder) (string, error)
	// The SQL directory's confirmed assignment bounds the qualification
	// reader and is rechecked after each independent state snapshot.
	ConfirmAssignment func(context.Context) error
	ValidUntil        time.Time
}

type CNPGQualificationStateReader struct {
	config    CNPGQualificationStateConfig
	target    orderTarget
	readOrder func(context.Context, dborderowner.EffectOrder) (dborderowner.QualificationOrder, error)
	registry  *dborderowner.QualificationReader
	published *dborderowner.PublishedQualificationReader
}

// OpenCNPGQualificationState binds the live controller and native profile to a
// separately scoped qualification role. It works without a registry writer.
func OpenCNPGQualificationState(ctx context.Context, database *pgxpool.Config, wal store.WALAuthority,
	cfg CNPGQualificationStateConfig,
) (*CNPGQualificationStateReader, error) {
	target, err := cfg.bindTarget()
	if err != nil {
		return nil, err
	}
	if cfg.PublishedServerTLS != nil {
		if cfg.ReadServerTLSSecretUID != nil || cfg.ConfirmAssignment == nil {
			return nil, dborderowner.ErrDenied
		}
		issuer, err := dborderowner.OpenPublishedQualificationReader(ctx, database, cfg.Namespace.Scope, wal)
		if err != nil {
			return nil, err
		}
		return &CNPGQualificationStateReader{config: cfg, target: target, published: issuer}, nil
	}
	registry, err := dborderowner.OpenQualificationReader(ctx, database, cfg.Namespace.Scope, wal)
	if err != nil {
		return nil, err
	}
	return &CNPGQualificationStateReader{config: cfg, target: target, readOrder: registry.Read, registry: registry}, nil
}

func (r *CNPGQualificationStateReader) Close() {
	if r.published != nil {
		r.published.Close()
		return
	}
	r.registry.Close()
}

// ReadFrozenPlan uses the same exact-scope read-only session and independent
// WAL confirmation as qualification state.
func (r *CNPGQualificationStateReader) ReadFrozenPlan(ctx context.Context, order dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error) {
	if r == nil || r.registry == nil || ctx == nil || order.Key.Scope != r.config.Namespace.Scope {
		return dborderowner.FrozenEffectPlan{}, dborderowner.ErrDenied
	}
	if !r.config.ValidUntil.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, r.config.ValidUntil)
		defer cancel()
	}
	return r.registry.ReadFrozenPlan(ctx, order)
}

// ValidUntil reports the limit of the enrolled assignment binding.
func (r *CNPGQualificationStateReader) ValidUntil() time.Time { return r.config.ValidUntil }

func (cfg CNPGQualificationStateConfig) bindTarget() (orderTarget, error) {
	if cfg.ReadProfile == nil || !validQualificationNamespace(cfg.Namespace) ||
		(cfg.ConfirmAssignment == nil) != cfg.ValidUntil.IsZero() {
		return orderTarget{}, dborderowner.ErrInvalid
	}
	return bindOrderTarget(cfg.Targets, cfg.Namespace.Scope, cfg.ControllerID, cfg.ControllerHomeAccountID, cfg.InstallationWorkload)
}

// Read composes fresh, independent facts for the exact effect order. Current
// derives its subject and spec coordinates from the private controller target.
// Its attempt and decision IDs come only from the confirmed registry.
func (r *CNPGQualificationStateReader) Read(ctx context.Context, order dborderowner.EffectOrder) (dbordereffect.CNPGQualificationState, error) {
	return r.read(ctx, order, nil)
}

// ReadForMaterialGrant confirms the active assignment, public profile and
// exact SQL/WAL order before the capture controller may grant a Secret read.
// The caller must not use the result as a TLS Secret identity or an approval
// to apply the order. Read supplies that additional native evidence.
func (r *CNPGQualificationStateReader) ReadForMaterialGrant(ctx context.Context, order dborderowner.EffectOrder) (dbordereffect.CNPGQualificationState, dbordereffect.CNPGOrderPlanProfile, error) {
	var profile dbordereffect.CNPGOrderPlanProfile
	state, err := r.read(ctx, order, &profile)
	return state, profile, err
}

func (r *CNPGQualificationStateReader) read(ctx context.Context, order dborderowner.EffectOrder, grantProfile *dbordereffect.CNPGOrderPlanProfile) (dbordereffect.CNPGQualificationState, error) {
	var state dbordereffect.CNPGQualificationState
	if r == nil || (r.readOrder == nil) == (r.published == nil) || ctx == nil || ctx.Err() != nil {
		return state, dborderowner.ErrUnavailable
	}
	cfg := r.config
	if order.Key.Scope != cfg.Namespace.Scope || !jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return state, dborderowner.ErrDenied
	}
	if cfg.ConfirmAssignment != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, cfg.ValidUntil)
		defer cancel()
		if ctx.Err() != nil || cfg.ConfirmAssignment(ctx) != nil || ctx.Err() != nil {
			return state, dborderowner.ErrUnavailable
		}
	}
	orders, err := r.target.discover(ctx)
	if err != nil {
		return state, err
	}
	index := slices.IndexFunc(orders, func(source SourceOrder) bool { return source.Key == order.Key })
	if index < 0 {
		return state, dborderowner.ErrDenied
	}
	profile, err := cfg.ReadProfile(ctx)
	if err != nil || ctx.Err() != nil {
		return state, dborderowner.ErrUnavailable
	}
	profileDigest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
	if err != nil || profile.Namespace != cfg.Namespace {
		return state, dborderowner.ErrDenied
	}
	latest, err := r.target.discover(ctx)
	if err != nil {
		return state, err
	}
	current := orders[index]
	if !slices.Contains(latest, current) {
		return state, dborderowner.ErrDenied
	}
	var qualification dborderowner.QualificationOrder
	var tlsSecretUID string
	if r.published != nil {
		if grantProfile != nil || profile.AccountCA == (dbordereffect.CNPGAccountCAEnrollment{}) || cfg.PublishedServerTLS == nil {
			return state, dborderowner.ErrDenied
		}
		qualification, err = r.published.ReadOpen(ctx, order, func(read context.Context, candidate dborderowner.QualificationOrder) error {
			if sourceOrder(candidate.Accepted.Admission) != current {
				return dborderowner.ErrDenied
			}
			var proofErr error
			tlsSecretUID, proofErr = cfg.PublishedServerTLS(read, profile, order, candidate)
			return proofErr
		})
	} else {
		qualification, err = r.readOrder(ctx, order)
	}
	if err != nil {
		return state, err
	}
	if ctx.Err() != nil {
		return state, dborderowner.ErrUnavailable
	}
	accepted := qualification.Accepted
	if sourceOrder(accepted.Admission) != current || accepted.AttemptID != order.AttemptID || accepted.DecisionID != order.DecisionID {
		return state, dborderowner.ErrDenied
	}
	if grantProfile == nil && !qualification.Closed && profile.AccountCA != (dbordereffect.CNPGAccountCAEnrollment{}) {
		if r.published == nil {
			if cfg.ReadServerTLSSecretUID == nil {
				return state, dborderowner.ErrUnavailable
			}
			tlsSecretUID, err = cfg.ReadServerTLSSecretUID(ctx, profile, order)
			if ctx.Err() != nil {
				return state, dborderowner.ErrUnavailable
			}
			if err != nil {
				return state, safeError(err)
			}
		}
		if !jwsv1.ValidJTI(tlsSecretUID) || tlsSecretUID == profile.AccountCA.CASecret.UID || tlsSecretUID == cfg.Namespace.NamespaceUID {
			return state, dborderowner.ErrDenied
		}
	}
	if cfg.ConfirmAssignment != nil {
		if ctx.Err() != nil || cfg.ConfirmAssignment(ctx) != nil || ctx.Err() != nil {
			return state, dborderowner.ErrUnavailable
		}
	}
	if grantProfile != nil {
		// Reuse exactly the profile bound to this state. Never publish a
		// profile from a failed or partially confirmed grant read.
		*grantProfile = profile
	}
	return dbordereffect.CNPGQualificationState{Accepted: accepted, Current: dborderowner.Admission{
		Key: current.Key, Class: current.Class, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID,
		ControllerSubjectID: current.ControllerSubjectID, AssignmentGeneration: current.AssignmentGeneration,
		SpecRevision: current.SpecRevision, SpecDigest: current.SpecDigest, ProtectedTargetsDigest: current.ProtectedTargetsDigest,
	}, Namespace: profile.Namespace, ProfileDigest: profileDigest, Frozen: qualification.Frozen, Closed: qualification.Closed,
		TLSSecretUID: tlsSecretUID}, nil
}
