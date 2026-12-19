// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
)

// NativeEffectSigningConfig supplies the scoped owner's separately enrolled
// effect keys. Their public pins belong to NativeProofAuthorities.Keys. The
// owner itself binds the current checks to the opened native ports.
type NativeEffectSigningConfig struct {
	Permit      dborderproof.SigningKey
	Outcome     dborderproof.SigningKey
	Resources   dborderproof.SigningKey
	Publication dborderproof.SigningKey
}

type nativeEffectSigning struct {
	checks                              nativeEffectChecks
	permit, outcome, resources, publish *dborderproof.Signer
	maxPermit                           time.Duration
}

func configureNativeEffectSigning(lifetime context.Context, config *NativeOwnerConfig, settings dborderproof.Settings) (*nativeEffectSigning, error) {
	keys := config.EffectSigning
	if keys == nil {
		return nil, nil
	}
	if lifetime == nil || lifetime.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	until, bounded := lifetime.Deadline()
	if !bounded || !time.Now().Before(until) || !config.Registry.EnvironmentScoped || config.MaxPermit <= 0 ||
		config.MaxPermit > dborderproof.MaxValidity || config.ControllerHomeAccountID == "" {
		return nil, dborderowner.ErrInvalid
	}
	cnpg, bao := &config.CNPG, &config.OpenBao
	checks := &config.Proof.Checks
	if checks.Permit != nil || checks.Outcome != nil || checks.Resources != nil || checks.Publication != nil || checks.Correlation != nil ||
		cnpg.Admission.SignPermit != nil || cnpg.SignOutcome != nil || cnpg.SignResources != nil ||
		bao.Broker.SignPermit != nil || bao.SignOutcome != nil || config.SignPublication != nil {
		return nil, dborderowner.ErrInvalid
	}

	s := &nativeEffectSigning{checks: nativeEffectChecks{lifetime: lifetime, namespace: cnpg.Writer.Namespace, vault: config.Registry.Vault},
		maxPermit: config.MaxPermit}
	installed := bindNativeEffectChecks(checks.Admission, checks.Close, &s.checks)
	for _, entry := range [...]struct {
		role dborderproof.Role
		key  dborderproof.SigningKey
		dest **dborderproof.Signer
	}{
		{dborderproof.PermitRole, keys.Permit, &s.permit},
		{dborderproof.OutcomeRole, keys.Outcome, &s.outcome},
		{dborderproof.ResourcesRole, keys.Resources, &s.resources},
		{dborderproof.PublicationRole, keys.Publication, &s.publish},
	} {
		pin := config.Proof.Keys[entry.role]
		public := pin.PublicKey
		if pin.Issuer != entry.key.Issuer || pin.KeyID != entry.key.KeyID ||
			len(entry.key.PrivateKey) != ed25519.PrivateKeySize || !public.Equal(entry.key.PrivateKey.Public()) ||
			public.Equal(cnpg.Plan.ApprovalKey) || cnpg.Guard.UsesLeaseKey(public) ||
			public.Equal(bao.IssuanceVerificationKey) || public.Equal(bao.Enrollment.LeasePublicKey) {
			return nil, dborderowner.ErrDenied
		}
		signer, err := dborderproof.NewSigner(settings, entry.role, entry.key, installed)
		if err != nil {
			return nil, err
		}
		*entry.dest = signer
	}
	guard, writer := cnpg.Guard, cnpg.Writer.Writer
	s.checks.guard = func(ctx context.Context) (time.Time, error) {
		return guard.Confirm(ctx, s.checks.namespace, writer)
	}
	*checks = installed
	cnpg.Admission.SignPermit, bao.Broker.SignPermit = s.signCNPGPermit, s.signBindingPermit
	cnpg.SignOutcome, bao.SignOutcome = s.signCNPGOutcome, s.signBindingOutcome
	cnpg.SignResources, config.SignPublication = s.signResources, s.publish.SignPublication
	return s, nil
}

func (s *nativeEffectSigning) signCNPGPermit(ctx context.Context, claim dbordereffect.CreateClaim) (dbordereffect.SignedCreatePermit, error) {
	var none dbordereffect.SignedCreatePermit
	intent := claim.Request.Intent
	if claim.Target.NamespaceTarget != s.checks.namespace || intent.Operation == dborderowner.CreateBinding ||
		dbordereffect.TargetDigest(claim.Target, intent.Operation) != intent.TargetDigest {
		return none, dborderowner.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil || s.checks.lifetime.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	until, err := s.checks.guard(ctx)
	if err != nil {
		return none, err
	}
	permit, proof, err := s.issuePermit(ctx, claim.Request, until)
	return dbordereffect.SignedCreatePermit{Permit: permit, Proof: proof}, err
}

func (s *nativeEffectSigning) signBindingPermit(ctx context.Context, claim dbordereffect.OpenBaoBindingClaim) (dbordereffect.SignedOpenBaoBindingPermit, error) {
	if ctx == nil || ctx.Err() != nil {
		return dbordereffect.SignedOpenBaoBindingPermit{}, dborderowner.ErrUnavailable
	}
	// openNativeOpenBao supplies a context bounded by current native material
	// evidence for this exact claim before invoking the enrolled signer.
	until, bounded := ctx.Deadline()
	intent := claim.Request.Intent
	if !bounded || intent.Operation != dborderowner.CreateBinding || claim.Target.Vault != s.checks.vault {
		return dbordereffect.SignedOpenBaoBindingPermit{}, dborderowner.ErrDenied
	}
	binding, err := s.checks.expectedBinding(intent.Order.Key)
	if err != nil {
		return dbordereffect.SignedOpenBaoBindingPermit{}, err
	}
	if claim.Target.Binding != binding {
		return dbordereffect.SignedOpenBaoBindingPermit{}, dborderowner.ErrDenied
	}
	permit, proof, err := s.issuePermit(ctx, claim.Request, until)
	return dbordereffect.SignedOpenBaoBindingPermit{Permit: permit, Proof: proof}, err
}

func (s *nativeEffectSigning) issuePermit(ctx context.Context, ask dborderowner.EffectRequest, until time.Time) (dborderowner.EffectPermit, []byte, error) {
	var empty dborderowner.EffectPermit
	now := time.Now()
	expires := minDeadline(now.Add(s.maxPermit), until)
	if deadline, ok := ctx.Deadline(); ok {
		expires = minDeadline(expires, deadline)
	}
	if deadline, ok := s.checks.lifetime.Deadline(); ok {
		expires = minDeadline(expires, deadline)
	}
	expires = expires.UTC().Truncate(time.Microsecond)
	if ctx.Err() != nil || s.checks.lifetime.Err() != nil || !now.Before(expires) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	permit := dborderowner.EffectPermit{ID: id.String(), RequestID: ask.RequestID, CNPGAttemptID: ask.CNPGAttemptID, Intent: ask.Intent, ExpiresAt: expires}
	proof, err := s.permit.SignPermit(ctx, permit)
	if err != nil {
		return empty, nil, err
	}
	if s.checks.lifetime.Err() != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	return permit, proof, nil
}

func (s *nativeEffectSigning) signCNPGOutcome(ctx context.Context, observed dbordereffect.CNPGCreateObservation) ([]byte, error) {
	if observed.Outcome.Intent.Operation == dborderowner.CreateBinding {
		return nil, dborderowner.ErrDenied
	}
	return s.outcome.SignAppliedOutcome(ctx, observed.Outcome)
}

func (s *nativeEffectSigning) signBindingOutcome(ctx context.Context, observed dbordereffect.OpenBaoBindingObservation) ([]byte, error) {
	if observed.Outcome.Intent.Operation != dborderowner.CreateBinding {
		return nil, dborderowner.ErrDenied
	}
	return s.outcome.SignAppliedOutcome(ctx, observed.Outcome)
}

func (s *nativeEffectSigning) signResources(ctx context.Context, observed dbordereffect.CNPGResourceEvidence) ([]byte, error) {
	return s.resources.SignResources(ctx, observed.Attestation)
}

func minDeadline(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
