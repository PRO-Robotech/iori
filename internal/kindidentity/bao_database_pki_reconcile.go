// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type BaoDatabaseDataPKIConfirmation struct {
	Assignment       DatabaseEnrollmentConfirmation
	Publication      dborderowner.Publication
	DecisionID       string
	ServerSPKISHA256 [sha256.Size]byte
}

type BaoDatabaseDataPKIConfig struct {
	Scope              dborderowner.Scope
	OpenBaoOrigin      string
	TLSCA              []byte
	Anchors            map[string]string
	D5IssuerID         string
	KubernetesAccessor string
	ServerSPKISHA256   [sha256.Size]byte
	// Confirm performs a fresh, WAL-confirmed read of the exact publication
	// and active assignment before certificate issuance.
	Confirm func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error)
	// KubernetesJWT supplies the projected role-audience credential of the
	// existing openbao-platform-controller for each role in the plan's Controller delegation.
	KubernetesJWT DatabaseEnrollmentKubernetesJWT
}

// ReconcileBaoDatabaseDataPKI verifies the fixed root ACL and installs the native PKI role
// and signer login for the publication. The returned public Issuer is ready
// for the installation's Kubernetes reconciliation under the same WAL fence.
func ReconcileBaoDatabaseDataPKI(ctx context.Context, cfg BaoDatabaseDataPKIConfig,
	publication dborderowner.Publication,
) (BaoDatabaseDataPKIPlan, error) {
	var none BaoDatabaseDataPKIPlan
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || cfg.KubernetesJWT == nil ||
		publication.Key.Scope != cfg.Scope || publication.Vault.Origin != cfg.OpenBaoOrigin ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return none, errDatabaseDataPKI
	}
	plan, err := PlanBaoDatabaseDataPKI(publication, cfg.D5IssuerID, cfg.TLSCA, cfg.KubernetesAccessor)
	if err != nil {
		return none, err
	}
	root, intermediate := databaseDataCertificateAuthorities(cfg.Anchors)
	if root == nil {
		return none, errDatabaseDataPKI
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, cfg.TLSCA)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	transport := bao.http.Transport.(*http.Transport)
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return errDatabaseDataPKI
		}
		return nil
	}
	if err := bao.reconcileDatabaseDataPKI(ctx, cfg, publication, plan, root, intermediate); err != nil {
		return none, err
	}
	return plan, nil
}

func (b baoClient) reconcileDatabaseDataPKI(ctx context.Context, cfg BaoDatabaseDataPKIConfig, publication dborderowner.Publication,
	plan BaoDatabaseDataPKIPlan, root, intermediate *x509.Certificate,
) error {
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	ctx, stop := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(root.NotAfter, intermediate.NotAfter))
	defer stop()
	before, err := confirmDatabaseDataPKI(ctx, cfg, publication)
	if err != nil {
		return err
	}
	reader, readExpiry, err := b.loginDatabaseDataPKIController(ctx, cfg, before, plan.Controller.Reader)
	if err != nil {
		return err
	}
	writer, writeExpiry, err := b.loginDatabaseDataPKIController(ctx, cfg, before, plan.Controller.Writer)
	if err != nil {
		return err
	}
	if reader == writer {
		return errDatabaseDataPKI
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readExpiry, writeExpiry))
	defer expire()

	rootPolicy, err := planDatabaseDataPKIRootAuthorization(cfg.D5IssuerID, cfg.KubernetesAccessor)
	if err != nil {
		return err
	}
	checkCurrent := func(ctx context.Context) (time.Time, error) {
		if err := b.verifyDatabaseDataPKIIssuer(ctx, reader, cfg.D5IssuerID, root, intermediate); err != nil {
			return time.Time{}, err
		}
		if err := b.verifyDatabaseDataPKIRootAuthorization(ctx, reader, rootPolicy); err != nil {
			return time.Time{}, err
		}
		fresh, err := confirmDatabaseDataPKI(ctx, cfg, publication)
		if err != nil || !fresh.sameAssignment(before) {
			return time.Time{}, errDatabaseDataPKI
		}
		return fresh.ValidUntil, nil
	}
	if _, err := checkCurrent(ctx); err != nil {
		return err
	}
	signer := FoundationRole{Name: plan.Signer.Name, ServiceAccount: plan.Issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name,
		Namespace: plan.Issuer.Metadata.Namespace}
	records := [...]struct {
		path    string
		body    any
		matches func(map[string]any) bool
	}{
		{plan.PKIRolePath, plan.PKIRoleParameters, func(data map[string]any) bool {
			return matchRouteIssuerPKIRole(data, plan.PKIRoleParameters)
		}},
		{plan.Signer.RolePath, plan.Signer.RoleBody, func(data map[string]any) bool {
			return matchesDatabaseDataPKIKubernetesRole(data, plan.Signer, signer, databaseDataPKISignerTTL)
		}},
	}
	readRecords := func(requireAll bool) error {
		missing := false
		for _, record := range records {
			found, err := b.readDatabaseEnrollmentRecord(ctx, reader, record.path)
			if err != nil {
				return err
			}
			if found == nil && !requireAll {
				missing = true
				continue
			}
			if missing || !record.matches(found) {
				return errDatabaseDataPKI
			}
		}
		return ctx.Err()
	}
	// Inspect every record before making changes. A present login without its
	// exact preceding PKI role is an invalid partial enrollment.
	if err := readRecords(false); err != nil {
		return err
	}
	client := databaseEnrollmentClient{baoClient: b, checkWrite: checkCurrent}
	for _, record := range records {
		if _, err := client.ensureDatabaseEnrollmentRecord(ctx, reader, writer, record.path, record.path, record.body, record.matches); err != nil {
			return err
		}
	}
	if err := readRecords(true); err != nil {
		return err
	}
	until, err := checkCurrent(ctx)
	if err != nil {
		return err
	}
	return checkDatabaseEnrollmentDeadline(ctx, until)
}

func confirmDatabaseDataPKI(ctx context.Context, cfg BaoDatabaseDataPKIConfig,
	publication dborderowner.Publication,
) (DatabaseEnrollmentConfirmation, error) {
	if err := ctx.Err(); err != nil {
		return DatabaseEnrollmentConfirmation{}, err
	}
	started := time.Now()
	fact, err := cfg.Confirm(ctx, publication.Key)
	publication.PublishedAt = publication.PublishedAt.UTC()
	fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
	if err != nil || ctx.Err() != nil || fact.Publication != publication || fact.ServerSPKISHA256 != cfg.ServerSPKISHA256 ||
		!fact.Assignment.valid(publication.Key.Scope, publication.Enrollment.Generation, started, time.Now()) {
		return DatabaseEnrollmentConfirmation{}, errDatabaseDataPKI
	}
	return fact.Assignment, nil
}

func (b baoClient) verifyDatabaseDataPKIIssuer(ctx context.Context, token, issuerID string, root, intermediate *x509.Certificate) error {
	var reply kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, databaseDataPKIIssuerPath, token, nil, &reply); err != nil {
		return err
	}
	issuer := reply.Data
	defer clear(issuer.PrivateKey)
	now := time.Now()
	canIssue := slices.Contains(strings.Split(issuer.Usage, ","), "issuing-certificates")
	if !canIssue || len(issuer.PrivateKey) != 0 || issuer.IssuerID != issuerID || !entityID.MatchString(issuer.KeyID) ||
		!sameKindPKICert(issuer.Certificate, intermediate) || !kindPKIChain(issuer.Chain, intermediate, root) ||
		now.Before(intermediate.NotBefore) || !now.Before(intermediate.NotAfter) {
		return errDatabaseDataPKI
	}
	return ctx.Err()
}

func matchesDatabaseDataPKIKubernetesRole(data map[string]any, role DatabaseEnrollmentKubernetesRole, identity FoundationRole, ttl int) bool {
	policyName, ok := strings.CutPrefix(role.PolicyPath, databaseDataPKIPolicyPath)
	if !ok || !jwsv1.ValidID(policyName) || role.Name != identity.Name {
		return false
	}
	identity.Name = policyName
	expected := baoAuditRole{role: identity, audience: role.Audience, ttl: ttl}
	return len(expected.differentFields(data)) == 0 &&
		(data["policies"] == nil || baoAuditSingleton(data["policies"], identity.Name) || databaseDataEmptyArray(data["policies"]))
}

func (b baoClient) verifyDatabaseDataPKIAuthorization(ctx context.Context, token string, role DatabaseEnrollmentKubernetesRole,
	identity FoundationRole, ttl int,
) error {
	record, err := b.readDatabaseEnrollmentRecord(ctx, token, role.PolicyPath)
	policy := role
	policy.Name = strings.TrimPrefix(role.PolicyPath, databaseDataPKIPolicyPath)
	if err != nil || !matchesDatabaseEnrollmentPolicy(record, policy) || record["expiration"] != nil {
		return errors.Join(errDatabaseDataPKI, err)
	}
	record, err = b.readDatabaseEnrollmentRecord(ctx, token, role.RolePath)
	if err != nil || !matchesDatabaseDataPKIKubernetesRole(record, role, identity, ttl) {
		return errors.Join(errDatabaseDataPKI, err)
	}
	return ctx.Err()
}

func (b baoClient) loginDatabaseDataPKIController(ctx context.Context, cfg BaoDatabaseDataPKIConfig,
	before DatabaseEnrollmentConfirmation, role DatabaseEnrollmentKubernetesRole,
) (string, time.Time, error) {
	credential, until, err := cfg.KubernetesJWT(ctx, role.Name, role.Audience, before)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return "", time.Time{}, errDatabaseDataPKI
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	return b.loginDatabasePKIRole(ctx, role.Name, credential)
}

func (b baoClient) loginDatabasePKIRole(ctx context.Context, roleName, credential string) (string, time.Time, error) {
	actor, actorErr := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	auditor := FoundationAuditor()
	if actorErr != nil || ctx.Err() != nil || actor.Namespace != auditor.Namespace || actor.ServiceAccount != auditor.ServiceAccount {
		return "", time.Time{}, errDatabaseDataPKI
	}
	body, err := json.Marshal(map[string]string{"role": roleName, "jwt": credential})
	defer clear(body)
	if err != nil {
		return "", time.Time{}, errDatabaseDataPKI
	}
	var reply struct {
		Auth struct {
			Token            string            `json:"client_token"`
			Type             string            `json:"token_type"`
			Entity           string            `json:"entity_id"`
			Policies         []string          `json:"policies"`
			TokenPolicies    []string          `json:"token_policies"`
			IdentityPolicies []string          `json:"identity_policies"`
			Metadata         map[string]string `json:"metadata"`
			TTL              int               `json:"lease_duration"`
			Renewable        bool              `json:"renewable"`
		} `json:"auth"`
	}
	started := time.Now()
	if err := databaseEnrollmentContextErr(ctx); err != nil {
		return "", time.Time{}, err
	}
	if err := b.call(ctx, http.MethodPost, "auth/"+FoundationAuthMount+"/login", "", body, &reply); err != nil {
		return "", time.Time{}, err
	}
	auth := reply.Auth
	expiry := started.Add(time.Duration(auth.TTL) * time.Second)
	if auth.Token == "" || auth.Type != FoundationTokenType || auth.Renewable || auth.TTL <= 0 ||
		auth.TTL > DatabaseEnrollmentAuthorizationTTLSeconds || !jwsv1.ValidID(auth.Entity) ||
		!slices.Equal(auth.Policies, []string{roleName}) || !slices.Equal(auth.TokenPolicies, []string{roleName}) || len(auth.IdentityPolicies) != 0 ||
		auth.Metadata["role"] != roleName || auth.Metadata["service_account_namespace"] != auditor.Namespace ||
		auth.Metadata["service_account_name"] != auditor.ServiceAccount || auth.Metadata["service_account_uid"] != actor.UID ||
		checkDatabaseEnrollmentDeadline(ctx, expiry) != nil {
		return "", time.Time{}, errDatabaseDataPKI
	}
	return auth.Token, expiry, nil
}
