// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// NewBaoDatabaseCurrentBindingVerifier uses the installed platform JWTs to
// compare the actual per-order read ACL and its Kubernetes role to the exact
// plan. Its session can inspect authorization records without reading KV data.
func NewBaoDatabaseCurrentBindingVerifier() (func(context.Context, DatabaseCurrentBindingTarget,
	DatabaseCurrentBindingPurpose, DatabaseEnrollmentConfirmation,
) error, func(), error) {
	tokens, err := openDatabasePlatformTokens()
	if err != nil {
		return nil, nil, err
	}
	anchors, err := projectedPlatformTrust(time.Now(), databaseKindPKIProfile, func(name string) ([]byte, error) {
		return readProjected(consumerCATrustDir + "/" + name)
	})
	if err != nil {
		tokens.Close()
		return nil, nil, err
	}
	verify := func(ctx context.Context, target DatabaseCurrentBindingTarget, purpose DatabaseCurrentBindingPurpose,
		assignment DatabaseEnrollmentConfirmation,
	) error {
		return verifyBaoDatabaseCurrentBinding(ctx, tokens, []byte(anchors[consumerCAServingAnchor]), target, purpose, assignment)
	}
	return verify, tokens.Close, nil
}

func verifyBaoDatabaseCurrentBinding(ctx context.Context, tokens *BaoDatabaseEnrollmentTokenSource, ca []byte,
	target DatabaseCurrentBindingTarget, purpose DatabaseCurrentBindingPurpose, assignment DatabaseEnrollmentConfirmation,
) error {
	scope, generation := target.Order.Key.Scope, target.Enrollment.Generation
	if ctx == nil || ctx.Err() != nil || !assignment.ValidEnrollment(scope, generation, assignment.ObservedAt, time.Now()) {
		return dborderowner.ErrUnavailable
	}
	if purpose == DatabaseCurrentBindingAudit {
		ctx, cancel := context.WithDeadline(ctx, assignment.ValidUntil)
		defer cancel()
		auditor, closeAudit, err := openPlatformAudit(ctx)
		if err != nil {
			return err
		}
		defer closeAudit()
		read := func(path string) (map[string]any, error) { return readBaoAudit(ctx, auditor, path) }
		if err := verifyDatabaseBindingAudit(read); err != nil {
			return err
		}
		p, _ := databaseCurrentBindingProfileFor(purpose)
		if err := checkDatabaseAuditHashPolicy(read, p.identity.Name); err != nil {
			return err
		}
		data, err := read(p.identity.Path())
		role := DatabaseEnrollmentKubernetesRole{Name: p.identity.Name, Audience: p.audience}
		if err != nil || !matchesDatabaseProbeServiceRole(data, role, p.audience, p.uses, p.identity, databaseOfferReaderTTL) {
			return dborderowner.ErrDenied
		}
		return checkDatabaseEnrollmentDeadline(ctx, assignment.ValidUntil)
	}
	profile, _, _, err := target.role(purpose)
	if err != nil {
		return err
	}
	roles, err := databaseCurrentBindingRoles(target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, assignment.ValidUntil)
	defer cancel()
	bao, err := databaseEnrollmentBao(target.Vault.Origin, ca)
	if err != nil {
		return err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(target.ServerSPKI)
	projected := func(ctx context.Context, name, audience string, _ DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		switch name {
		case DatabaseEnrollmentPolicyIssuerRole:
			return tokens.enrollmentCredential(ctx, tokens.policyTokenPath, audience, assignment.ValidUntil)
		case DatabaseEnrollmentRoleIssuerRole:
			return tokens.enrollmentCredential(ctx, tokens.roleTokenPath, audience, assignment.ValidUntil)
		default:
			return "", time.Time{}, dborderowner.ErrDenied
		}
	}
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, projected, assignment)
	if err != nil {
		return err
	}
	ctx, expire := context.WithDeadline(ctx, issuer.expiresAt)
	defer expire()
	if err := bao.checkDatabaseEnrollmentIssuers(ctx, issuer.policyToken, issuer.issuers); err != nil {
		return err
	}
	for _, role := range roles {
		if role.Name != profile.identity.Name {
			continue
		}
		if err := bao.checkDatabaseEnrollmentPolicy(ctx, issuer.bindingToken, role); err != nil {
			return err
		}
		data, err := bao.readDatabaseEnrollmentRecord(ctx, issuer.policyToken, role.RolePath)
		if err != nil || !matchesDatabaseManagedKubernetesRole(data, role) {
			return dborderowner.ErrDenied
		}
		return checkDatabaseEnrollmentDeadline(ctx, issuer.expiresAt)
	}
	return dborderowner.ErrDenied
}

// VerifyInstalledDatabaseV2InitialBinding accepts only an independently
// installed role, policy and mount for signing the exact binding lease.
func VerifyInstalledDatabaseV2InitialBinding(ctx context.Context, target DatabaseCurrentBindingTarget,
	confirm DatabaseInitialBindingConfirmationSource,
) (DatabaseInitialBindingReceipt, error) {
	var none DatabaseInitialBindingReceipt
	if target.Vault.Origin != platformLoginOrigin || confirm == nil {
		return none, dborderowner.ErrInvalid
	}
	before, err := confirmDatabaseInitialBinding(ctx, confirm, target.Order.Key)
	entry := before.Enrollment
	if err != nil || entry.Vault != target.Vault || entry.OpenBao != target.Enrollment || entry.Binding != target.Binding ||
		entry.Order.AttemptID != target.Order.AttemptID || entry.Order.DecisionID != target.Order.DecisionID {
		return none, dborderowner.ErrDenied
	}
	p, err := planDatabaseInitialBinding(target.Vault.Origin, target.Vault.KVMount+"/data/orders", entry)
	if err != nil {
		return none, err
	}
	environment, err := planDatabaseKubernetesEnrollment(target.Order.Key.Scope, target.Enrollment.Generation)
	if err != nil {
		return none, err
	}
	tokens, err := openDatabasePlatformTokens()
	if err != nil {
		return none, err
	}
	defer tokens.Close()
	anchors, err := projectedPlatformTrust(time.Now(), databaseKindPKIProfile, func(name string) ([]byte, error) {
		return readProjected(consumerCATrustDir + "/" + name)
	})
	if err != nil {
		return none, err
	}
	bao, err := databaseEnrollmentBao(target.Vault.Origin, []byte(anchors[consumerCAServingAnchor]))
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(target.ServerSPKI)
	current := func(ctx context.Context) (DatabaseEnrollmentConfirmation, error) {
		after, err := confirmDatabaseInitialBinding(ctx, confirm, target.Order.Key)
		if err != nil || after.WriterSessionID != before.WriterSessionID || after.Enrollment != before.Enrollment || !after.Assignment.sameAssignment(before.Assignment) {
			return DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
		}
		return after.Assignment, nil
	}
	ctx, cancel := context.WithDeadline(ctx, before.Assignment.ValidUntil)
	defer cancel()
	login := tokens.forDatabaseEnrollment(p.delegation.Reader, p.delegation.Writer, current)
	token, expiry, err := bao.loginDatabaseEnrollment(ctx, login, before.Assignment, p.delegation.Reader)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, expiry)
	defer expire()
	if err := bao.verifyDatabaseInitialBindingRoute(ctx, token, p, environment.metadata()); err != nil {
		return none, err
	}
	if err := bao.verifyDatabaseInitialBindingRecords(ctx, token, p); err != nil {
		return none, err
	}
	after, err := current(ctx)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, after.ValidUntil) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return DatabaseInitialBindingReceipt{Enrollment: entry, Role: p.name, Policy: p.name}, nil
}
