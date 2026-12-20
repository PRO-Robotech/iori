// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// DatabaseInitialBindingEnrollment identifies the WAL-confirmed accepted
// order, its initial binding and the active native OpenBao incarnation.
type DatabaseInitialBindingEnrollment struct {
	Order   dborderowner.AcceptedOrder
	Binding dborderowner.Binding
	Vault   vaultkv.Endpoint
	OpenBao databaseidentity.OpenBaoEnrollment
}

type DatabaseInitialBindingConfirmation struct {
	// Keep the writer lifetime separate from the pre-writer assignment used
	// by the Kubernetes enrollment logins.
	WriterSessionID string
	Assignment      DatabaseEnrollmentConfirmation
	Enrollment      DatabaseInitialBindingEnrollment
}

// Confirm reads the exact accepted order and current declaration, federated
// workload, Environment and OpenBao incarnation through the assignment
// directory and independent WAL. The key only selects the evidence.
type DatabaseInitialBindingConfirmationSource func(context.Context, dborderowner.Key) (DatabaseInitialBindingConfirmation, error)

type DatabaseInitialBindingReconcileConfig struct {
	OpenBaoOrigin, VaultPathPrefix string
	TLSCA                          []byte
	ServerSPKISHA256               [sha256.Size]byte
	Confirm                        DatabaseInitialBindingConfirmationSource
	Tokens                         *BaoDatabaseEnrollmentTokenSource
}

// DatabaseInitialBindingReceipt is the public observation of the installed
// role and ACL. Minting still requires the exact signed enrollment lease.
type DatabaseInitialBindingReceipt struct {
	Enrollment DatabaseInitialBindingEnrollment
	Role       string
	Policy     string
}

// ReconcileBaoDatabaseInitialBinding establishes the write lease's native
// prerequisites before the first binding CAS. It accepts work from the
// pre-publication authority and uses only the platform's scoped Kubernetes
// auth credentials.
func ReconcileBaoDatabaseInitialBinding(ctx context.Context, cfg DatabaseInitialBindingReconcileConfig,
	key dborderowner.Key,
) (DatabaseInitialBindingReceipt, error) {
	if cfg.Tokens == nil || cfg.Tokens.api.client == nil {
		return DatabaseInitialBindingReceipt{}, dborderowner.ErrInvalid
	}
	return reconcileDatabaseInitialBinding(ctx, cfg, key, cfg.Tokens.forDatabaseEnrollment)
}

type databaseInitialBindingTokens func(reader, writer DatabaseEnrollmentKubernetesRole,
	confirm func(context.Context) (DatabaseEnrollmentConfirmation, error),
) DatabaseEnrollmentKubernetesJWT

func reconcileDatabaseInitialBinding(ctx context.Context, cfg DatabaseInitialBindingReconcileConfig, key dborderowner.Key,
	tokens databaseInitialBindingTokens,
) (DatabaseInitialBindingReceipt, error) {
	var none DatabaseInitialBindingReceipt
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || tokens == nil || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return none, dborderowner.ErrInvalid
	}
	if !dborderbridge.ValidNativePublicationScope(key.Scope) || !databaseidentity.ValidRequestID(key.RequestID) {
		return none, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	before, err := confirmDatabaseInitialBinding(ctx, cfg.Confirm, key)
	if err != nil {
		return none, err
	}
	plan, err := planDatabaseInitialBinding(cfg.OpenBaoOrigin, cfg.VaultPathPrefix, before.Enrollment)
	if err != nil {
		return none, err
	}
	confirm := func(ctx context.Context) (DatabaseEnrollmentConfirmation, error) {
		current, err := confirmDatabaseInitialBinding(ctx, cfg.Confirm, key)
		if err != nil || current.WriterSessionID != before.WriterSessionID ||
			!current.Assignment.sameAssignment(before.Assignment) || current.Enrollment != before.Enrollment {
			return DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
		}
		return current.Assignment, nil
	}
	checkCurrent := func(ctx context.Context) (time.Time, error) {
		fact, err := confirm(ctx)
		return fact.ValidUntil, err
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, cfg.TLSCA)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(cfg.ServerSPKISHA256)
	environment, err := planDatabaseKubernetesEnrollment(key.Scope, plan.enrollment.OpenBao.Generation)
	if err != nil {
		return none, err
	}
	envJWT := tokens(environment.roles[0], environment.roles[1], confirm)
	envToken, envExpiry, err := bao.loginDatabaseEnrollment(ctx, envJWT, before.Assignment, environment.roles[0])
	if err != nil {
		return none, err
	}
	verifyEnvironment := func(ctx context.Context) error {
		read, stop := context.WithDeadline(ctx, envExpiry)
		defer stop()
		return bao.verifyDatabaseInitialBindingRoute(read, envToken, plan, environment.metadata())
	}
	if err := verifyEnvironment(ctx); err != nil {
		return none, err
	}
	jwt := tokens(plan.delegation.Reader, plan.delegation.Writer, confirm)
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, jwt, before.Assignment)
	if err != nil {
		return none, err
	}
	if err := issuer.issue(ctx, []DatabaseEnrollmentKubernetesRole{plan.delegation.Reader, plan.delegation.Writer}, checkCurrent); err != nil {
		return none, err
	}
	reader, readExpiry, err := bao.loginDatabaseEnrollment(ctx, jwt, before.Assignment, plan.delegation.Reader)
	if err != nil {
		return none, err
	}
	writer, writeExpiry, err := bao.loginDatabaseEnrollment(ctx, jwt, before.Assignment, plan.delegation.Writer)
	if err != nil {
		return none, err
	}
	write, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readExpiry, writeExpiry))
	defer expire()
	checkWrite := func(ctx context.Context) (time.Time, error) {
		until, err := checkCurrent(ctx)
		if err != nil {
			return time.Time{}, err
		}
		read, stop := context.WithDeadline(ctx, until)
		defer stop()
		return until, verifyEnvironment(read)
	}
	installer := databaseEnrollmentClient{baoClient: bao, checkWrite: checkWrite}
	if err := installer.provisionDatabaseInitialBinding(write, reader, writer, plan); err != nil {
		return none, err
	}
	entry := plan.enrollment
	current, err := databaseCurrentBindingRoles(DatabaseCurrentBindingTarget{
		Order: dborderowner.EffectOrder{Key: key, AttemptID: entry.Order.AttemptID, DecisionID: entry.Order.DecisionID},
		Vault: entry.Vault, Binding: entry.Binding, Enrollment: entry.OpenBao,
	})
	if err != nil {
		return none, err
	}
	useRoles := make([]DatabaseEnrollmentKubernetesRole, 0, len(plan.reads)+2+len(current))
	for _, route := range plan.reads {
		useRoles = append(useRoles, route.role)
	}
	useRoles = append(useRoles, plan.issue.role, plan.lookup.role)
	useRoles = append(useRoles, current...)
	if err := issuer.issue(ctx, useRoles, checkWrite); err != nil {
		return none, err
	}
	if err := bao.verifyDatabaseInitialBindingRecords(write, reader, plan); err != nil {
		return none, err
	}
	if err := verifyEnvironment(ctx); err != nil {
		return none, err
	}
	until, err := checkCurrent(ctx)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return DatabaseInitialBindingReceipt{Enrollment: plan.enrollment, Role: plan.name, Policy: plan.name}, nil
}

func confirmDatabaseInitialBinding(ctx context.Context, confirm DatabaseInitialBindingConfirmationSource, key dborderowner.Key) (DatabaseInitialBindingConfirmation, error) {
	var none DatabaseInitialBindingConfirmation
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	started := time.Now()
	fact, err := confirm(ctx, key)
	now := time.Now()
	if err != nil || ctx.Err() != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if !fact.valid(key, started, now) {
		return none, dborderowner.ErrDenied
	}
	fact.Enrollment.Order.AcceptedAt = fact.Enrollment.Order.AcceptedAt.UTC()
	return fact, nil
}

func (b baoClient) verifyDatabaseInitialBindingRoute(ctx context.Context, token string, plan databaseInitialBindingPlan, metadata map[string]string) error {
	entry := plan.enrollment
	namespace, err := b.readDatabaseEnrollmentRecord(ctx, token, databaseEnrollmentNamespacePath(entry.Vault.Namespace))
	if err != nil {
		return errors.Join(dborderowner.ErrUnavailable, err)
	}
	if verifiedDatabaseEnrollmentNamespace(namespace, entry.Vault.Namespace, metadata) != entry.OpenBao.NamespaceID {
		return dborderowner.ErrDenied
	}
	base := entry.Vault.Namespace + "/"
	path := entry.Vault.KVMount
	mount, err := b.readDatabaseEnrollmentRecord(ctx, token, base+"sys/mounts/"+path)
	if err != nil {
		return errors.Join(dborderowner.ErrUnavailable, err)
	}
	config, err := b.readDatabaseEnrollmentRecord(ctx, token, base+path+"/config")
	if err != nil {
		return errors.Join(dborderowner.ErrUnavailable, err)
	}
	if verifiedDatabaseEnrollmentKVMount(mount, config) != entry.OpenBao.MountAccessor {
		return dborderowner.ErrDenied
	}
	return ctx.Err()
}

func (p databaseInitialBindingPlan) recordPaths() (policy, role string) {
	base := p.enrollment.Vault.Namespace + "/"
	return base + databaseBindingPolicyPath + p.name, base + databaseBindingTokenRolePath + p.name
}

func (b databaseEnrollmentClient) provisionDatabaseInitialBinding(ctx context.Context, reader, writer string, plan databaseInitialBindingPlan) error {
	policyPath, rolePath := plan.recordPaths()
	policy, err := b.readDatabaseEnrollmentRecord(ctx, reader, policyPath)
	if err != nil || (policy != nil && !plan.matchesPolicy(policy)) {
		return errors.Join(dborderowner.ErrDenied, err)
	}
	role, err := b.readDatabaseEnrollmentRecord(ctx, reader, rolePath)
	if err != nil || (role != nil && (policy == nil || !plan.matchesRole(role))) {
		return errors.Join(dborderowner.ErrDenied, err)
	}
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, policyPath, policyPath,
		map[string]any{"policy": plan.policy, "cas": "-1", "cas_required": true}, plan.matchesPolicy); err != nil {
		return err
	}
	_, err = b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, rolePath, rolePath, plan.roleBody, plan.matchesRole)
	return err
}

func (b baoClient) verifyDatabaseInitialBindingRecords(ctx context.Context, token string, plan databaseInitialBindingPlan) error {
	policyPath, rolePath := plan.recordPaths()
	policy, err := b.readDatabaseEnrollmentRecord(ctx, token, policyPath)
	if err != nil || !plan.matchesPolicy(policy) {
		return errors.Join(dborderowner.ErrDenied, err)
	}
	role, err := b.readDatabaseEnrollmentRecord(ctx, token, rolePath)
	if err != nil || !plan.matchesRole(role) {
		return errors.Join(dborderowner.ErrDenied, err)
	}
	return ctx.Err()
}

func (p databaseInitialBindingPlan) matchesPolicy(data map[string]any) bool {
	return databaseDataPolicyVersion(data, p.name, p.policy) == databaseInitialBindingPolicyVersion
}

func (p databaseInitialBindingPlan) matchesRole(data map[string]any) bool {
	const zero = json.Number("0")
	return data["name"] == p.name && baoAuditSingleton(data["allowed_policies"], p.name) &&
		baoAuditSingleton(data["disallowed_policies"], "default") &&
		databaseDataEmptyArray(data["allowed_policies_glob"]) && databaseDataEmptyArray(data["disallowed_policies_glob"]) &&
		databaseDataEmptyArray(data["allowed_entity_aliases"]) && databaseDataEmptyArray(data["token_bound_cidrs"]) &&
		databaseDataEmptyArray(data["bound_cidrs"]) && (data["token_strictly_bind_ip"] == nil || data["token_strictly_bind_ip"] == false) &&
		data["orphan"] == true && data["renewable"] == false && data["token_no_default_policy"] == true &&
		data["token_type"] == "service" && data["token_num_uses"] == json.Number("1") && data["path_suffix"] == "" &&
		data["period"] == zero && data["token_period"] == zero && data["token_explicit_max_ttl"] == zero && data["explicit_max_ttl"] == zero
}
