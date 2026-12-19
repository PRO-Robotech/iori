// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// DatabaseBindingEnrollmentConfirmation supplies the publication's exact
// metadata pin and current confirmed assignment and WAL.
type DatabaseBindingEnrollmentConfirmation struct {
	Pin        dborderowner.OpenBaoBindingFenceRequest
	Assignment DatabaseEnrollmentConfirmation
}

type DatabaseBindingEnrollmentReconcileConfig struct {
	Scope            dborderowner.Scope
	OpenBaoOrigin    string
	VaultPathPrefix  string
	TLSCA            []byte
	ServerSPKISHA256 [sha256.Size]byte
	// Confirm reads the exact publication and its active assignment through
	// the controller's independent authorities. Pin selects the record.
	Confirm       func(context.Context, dborderowner.OpenBaoBindingFenceRequest) (DatabaseBindingEnrollmentConfirmation, error)
	KubernetesJWT func(context.Context, string, string) (string, error)
}

type databaseBindingEnrollmentPlan struct {
	probes     databaseBindingProbePlan
	delegation DatabaseEnrollmentDelegation
	policy     string
	role       map[string]any
	path       string
}

// ReconcileBaoDatabaseBindingEnrollment installs the immutable native
// metadata role and ACL, followed by the proxy's readback and issuer roles.
// Each side effect requires a fresh confirmation of the published pin.
func ReconcileBaoDatabaseBindingEnrollment(ctx context.Context, cfg DatabaseBindingEnrollmentReconcileConfig, pin dborderowner.OpenBaoBindingFenceRequest) error {
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || cfg.KubernetesJWT == nil {
		return dborderowner.ErrInvalid
	}
	plan, err := planDatabaseBindingEnrollment(cfg, pin)
	if err != nil {
		return err
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, cfg.TLSCA)
	if err != nil {
		return err
	}
	defer bao.http.CloseIdleConnections()
	transport := bao.http.Transport.(*http.Transport)
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	before, err := confirmDatabaseBindingEnrollment(ctx, cfg, plan.probes.pin)
	if err != nil {
		return err
	}
	ctx, stop := context.WithDeadline(ctx, before.ValidUntil)
	defer stop()
	checkCurrent := func(ctx context.Context) (time.Time, error) {
		current, err := confirmDatabaseBindingEnrollment(ctx, cfg, plan.probes.pin)
		if err != nil {
			return time.Time{}, err
		}
		if !current.sameAssignment(before) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return current.ValidUntil, nil
	}

	login := DatabaseEnrollmentReconcileConfig{KubernetesJWT: cfg.KubernetesJWT}
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, login)
	if err != nil {
		return err
	}
	readRole, writeRole := plan.delegation.Reader, plan.delegation.Writer
	if err := issuer.issue(ctx, []DatabaseEnrollmentKubernetesRole{readRole, writeRole}, checkCurrent); err != nil {
		return err
	}
	reader, readExpiry, err := bao.loginDatabaseEnrollment(ctx, login, readRole)
	if err != nil {
		return err
	}
	writer, writeExpiry, err := bao.loginDatabaseEnrollment(ctx, login, writeRole)
	if err != nil {
		return err
	}
	ctx, session := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readExpiry, writeExpiry))
	defer session()
	for _, role := range []DatabaseEnrollmentKubernetesRole{readRole, writeRole} {
		if err := bao.checkDatabaseEnrollmentAuthority(ctx, reader, role); err != nil {
			return err
		}
	}

	checkRoute := func(ctx context.Context) (time.Time, error) {
		until, err := checkCurrent(ctx)
		if err != nil {
			return time.Time{}, err
		}
		return until, bao.checkDatabaseBindingRoute(ctx, reader, plan.probes)
	}
	if _, err := checkRoute(ctx); err != nil {
		return err
	}
	client := databaseEnrollmentClient{baoClient: bao, checkWrite: checkRoute}
	if err := client.provisionDatabaseBindingMetadata(ctx, reader, writer, plan); err != nil {
		return err
	}
	roles, err := plan.probes.roles()
	if err != nil {
		return err
	}
	return issuer.issue(ctx, roles, func(ctx context.Context) (time.Time, error) {
		until, err := checkRoute(ctx)
		if err != nil {
			return time.Time{}, err
		}
		return until, bao.verifyDatabaseBindingMetadata(ctx, reader, plan)
	})
}

func confirmDatabaseBindingEnrollment(ctx context.Context, cfg DatabaseBindingEnrollmentReconcileConfig,
	pin dborderowner.OpenBaoBindingFenceRequest,
) (DatabaseEnrollmentConfirmation, error) {
	started := time.Now()
	if ctx.Err() != nil {
		return DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
	}
	fact, err := cfg.Confirm(ctx, pin)
	fact.Pin.Enrollment.PolicyExpiresAt = fact.Pin.Enrollment.PolicyExpiresAt.UTC()
	if err != nil || ctx.Err() != nil || fact.Pin != pin || !fact.Assignment.valid(cfg.Scope, pin.Generation, started, time.Now()) {
		return DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
	}
	return fact.Assignment, nil
}

func planDatabaseBindingEnrollment(cfg DatabaseBindingEnrollmentReconcileConfig, pin dborderowner.OpenBaoBindingFenceRequest) (databaseBindingEnrollmentPlan, error) {
	var none databaseBindingEnrollmentPlan
	entry := pin.Enrollment.Enrollment
	probes, err := planDatabaseBindingProbes(cfg.Scope, entry.Read.Vault, cfg.VaultPathPrefix, cfg.ServerSPKISHA256, pin)
	if err != nil || entry.Read.Vault.Origin != cfg.OpenBaoOrigin {
		return none, dborderowner.ErrInvalid
	}

	base := entry.Read.Vault.Namespace + "/"
	plan := databaseBindingEnrollmentPlan{probes: probes, path: base, role: map[string]any{
		"allowed_policies": entry.Policy, "disallowed_policies": "default", "orphan": true, "renewable": false,
		"token_type": "service", "token_no_default_policy": true, "token_num_uses": "1", "token_explicit_max_ttl": databaseBindingMetadataTTL.String(),
	}}
	policy, err := databaseEnrollmentPolicyDocument(databaseEnrollmentRole{paths: map[string]any{
		entry.Read.Path: databaseEnrollmentRead(),
	}})
	if err != nil {
		return none, err
	}
	plan.policy = string(policy)
	plan.delegation, err = databaseBindingMetadataDelegation(plan)
	return plan, err
}

func databaseBindingMetadataDelegation(plan databaseBindingEnrollmentPlan) (DatabaseEnrollmentDelegation, error) {
	probes := plan.probes
	pin := probes.pin
	entry := pin.Enrollment.Enrollment
	hash := sha256.Sum256([]byte("iori/database/openbao/metadata-delegation/v1\x00" + pin.NamespaceID + "\x00" + pin.MountAccessor + "\x00" + entry.Role))
	prefix := databaseEnrollmentRoleNamePrefix + hex.EncodeToString(hash[:16])
	reads := make(map[string]databaseEnrollmentACL, len(probes.readRoutes())+4)
	for _, read := range probes.readRoutes() {
		reads[read.acl] = databaseEnrollmentRead()
		if read.sudo {
			reads[read.acl] = databaseEnrollmentRead("sudo")
		}
	}
	for _, suffix := range []string{"-r", "-w"} {
		reads["sys/policies/acl/"+prefix+suffix] = databaseEnrollmentRead()
		reads["auth/"+FoundationAuthMount+"/role/"+prefix+suffix] = databaseEnrollmentRead()
	}
	role := make(map[string][]any, len(plan.role))
	for name, value := range plan.role {
		role[name] = []any{value}
	}
	paths := map[string]databaseEnrollmentACL{
		probes.role.acl:   databaseEnrollmentWrite(role),
		probes.policy.acl: databaseEnrollmentWrite(map[string][]any{"policy": {plan.policy}, "cas": {"-1"}, "cas_required": {true}}),
	}
	reader, err := newDatabaseEnrollmentKubernetesRole(prefix+"-r", reads)
	if err != nil {
		return DatabaseEnrollmentDelegation{}, err
	}
	writer, err := newDatabaseEnrollmentKubernetesRole(prefix+"-w", paths)
	return DatabaseEnrollmentDelegation{Reader: reader, Writer: writer}, err
}

func (b baoClient) checkDatabaseBindingRoute(ctx context.Context, token string, plan databaseBindingProbePlan) error {
	pin := plan.pin
	namespace, err := b.readDatabaseEnrollmentRecord(ctx, token, plan.namespace.vault.Namespace+"/"+plan.namespace.path)
	labels, _ := namespace["custom_metadata"].(map[string]any)
	if err != nil || namespace["id"] != pin.NamespaceID || namespace["path"] != pin.Enrollment.Enrollment.Read.Vault.Namespace+"/" ||
		namespace["locked"] != false || namespace["tainted"] != false || labels["iori_database_generation"] != pin.Generation {
		return errors.Join(errors.New("OpenBao metadata namespace differs from the confirmed publication"), err)
	}
	mount, err := b.readDatabaseEnrollmentRecord(ctx, token, plan.mount.vault.Namespace+"/"+plan.mount.path)
	options, _ := mount["options"].(map[string]any)
	if err != nil || databaseEnrollmentMountAccessor(mount, "kv", "kv_") != pin.MountAccessor || options["version"] != "2" {
		return errors.Join(errors.New("OpenBao metadata KV mount differs from the confirmed publication"), err)
	}
	return ctx.Err()
}

func (b databaseEnrollmentClient) provisionDatabaseBindingMetadata(ctx context.Context, reader, writer string, plan databaseBindingEnrollmentPlan) error {
	entry := plan.probes.pin.Enrollment.Enrollment
	policyPath, rolePath := plan.path+databaseBindingPolicyPath+entry.Policy, plan.path+databaseBindingTokenRolePath+entry.Role
	policy, err := b.readDatabaseEnrollmentRecord(ctx, reader, policyPath)
	if err != nil || (policy != nil && !plan.matchesPolicy(policy)) {
		return errors.Join(errors.New("OpenBao metadata policy differs from the confirmed publication"), err)
	}
	role, err := b.readDatabaseEnrollmentRecord(ctx, reader, rolePath)
	if err != nil || (role != nil && (policy == nil || !plan.matchesRole(role))) {
		return errors.Join(errors.New("OpenBao metadata role differs from the confirmed publication"), err)
	}
	if _, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, policyPath, policyPath,
		map[string]any{"policy": plan.policy, "cas": "-1", "cas_required": true}, plan.matchesPolicy); err != nil {
		return err
	}
	_, err = b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, rolePath, rolePath, plan.role, plan.matchesRole)
	return err
}

func (b baoClient) verifyDatabaseBindingMetadata(ctx context.Context, reader string, plan databaseBindingEnrollmentPlan) error {
	entry := plan.probes.pin.Enrollment.Enrollment
	policy, err := b.readDatabaseEnrollmentRecord(ctx, reader, plan.path+databaseBindingPolicyPath+entry.Policy)
	if err != nil || !plan.matchesPolicy(policy) {
		return errors.Join(errors.New("OpenBao metadata policy changed during enrollment"), err)
	}
	role, err := b.readDatabaseEnrollmentRecord(ctx, reader, plan.path+databaseBindingTokenRolePath+entry.Role)
	if err != nil || !plan.matchesRole(role) {
		return errors.Join(errors.New("OpenBao metadata role changed during enrollment"), err)
	}
	return ctx.Err()
}

func (p databaseBindingEnrollmentPlan) matchesPolicy(data map[string]any) bool {
	return databaseDataPolicyVersion(data, p.probes.pin.Enrollment.Enrollment.Policy, p.policy) == databaseBindingPolicyVersion
}

func (p databaseBindingEnrollmentPlan) matchesRole(data map[string]any) bool {
	const zero, ttl = json.Number("0"), json.Number("5")
	entry := p.probes.pin.Enrollment.Enrollment
	return data["name"] == entry.Role && baoAuditSingleton(data["allowed_policies"], entry.Policy) &&
		baoAuditSingleton(data["disallowed_policies"], "default") &&
		databaseDataEmptyArray(data["allowed_policies_glob"]) && databaseDataEmptyArray(data["disallowed_policies_glob"]) &&
		databaseDataEmptyArray(data["allowed_entity_aliases"]) && databaseDataEmptyArray(data["token_bound_cidrs"]) &&
		databaseDataEmptyArray(data["bound_cidrs"]) && (data["token_strictly_bind_ip"] == nil || data["token_strictly_bind_ip"] == false) &&
		data["orphan"] == true && data["renewable"] == false && data["token_no_default_policy"] == true &&
		data["token_type"] == "service" && data["token_num_uses"] == json.Number("1") && data["path_suffix"] == "" &&
		data["period"] == zero && data["token_period"] == zero && data["token_explicit_max_ttl"] == ttl &&
		(data["explicit_max_ttl"] == nil || data["explicit_max_ttl"] == zero || data["explicit_max_ttl"] == ttl)
}

// ForBindingEnrollment restricts the controller token source to the two
// bootstrap issuers and the two exact scoped controller sessions.
func (s *BaoDatabaseEnrollmentTokenSource) ForBindingEnrollment(cfg DatabaseBindingEnrollmentReconcileConfig, pin dborderowner.OpenBaoBindingFenceRequest) (
	func(context.Context, string, string) (string, error), error,
) {
	if s == nil || s.api.client == nil || cfg.Confirm == nil {
		return nil, dborderowner.ErrInvalid
	}
	plan, err := planDatabaseBindingEnrollment(cfg, pin)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, role, audience string) (string, error) {
		if ctx == nil || audience != (FoundationRole{Name: role}).Audience() {
			return "", errDatabaseKubernetesAudience
		}
		var path string
		switch role {
		case DatabaseEnrollmentPolicyIssuerRole:
			path = s.policyTokenPath
		case DatabaseEnrollmentRoleIssuerRole:
			path = s.roleTokenPath
		case plan.delegation.Reader.Name, plan.delegation.Writer.Name:
		default:
			return "", errDatabaseKubernetesAudience
		}
		fact, err := confirmDatabaseBindingEnrollment(ctx, cfg, plan.probes.pin)
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithDeadline(ctx, fact.ValidUntil)
		defer cancel()
		if path != "" {
			token, _, err := s.readToken(ctx, path, audience)
			return token, err
		}
		return s.issue(ctx, audience)
	}, nil
}
