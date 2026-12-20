// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type BaoDatabaseV2ProviderCredentialsConfig struct {
	Enrollment     DatabaseEnrollmentReceipt
	Query          dbordereffect.OpenBaoProviderEnrollmentQuery
	Observer       DatabaseEnrollmentObserverLogin
	OfferTokenFile string
	AuditTokenFile string
	// Confirm verifies the exact live assignment and SQL/WAL enrollment.
	Confirm           BaoDatabaseEnrollmentConfirmationSource
	ConfirmFoundation BaoDatabaseFoundationAuditSource
}

// BaoDatabaseV2ProviderCredentials opens independent native credentials for
// one verified V2 provider. The root login only grants the installed audit
// device's hash endpoint. The other logins only read provider metadata.
type BaoDatabaseV2ProviderCredentials struct {
	query          dbordereffect.OpenBaoProviderEnrollmentQuery
	digest         [sha256.Size]byte
	observer       DatabaseEnrollmentObserverLogin
	offerTokenFile string
	auditTokenFile string
	namespacePath  string
	namespaceRole  string
	mountRole      string
	confirm        BaoDatabaseEnrollmentConfirmationSource
	foundation     BaoDatabaseFoundationAuditSource
}

func NewBaoDatabaseV2ProviderCredentials(cfg BaoDatabaseV2ProviderCredentialsConfig) (*BaoDatabaseV2ProviderCredentials, error) {
	if cfg.Observer.OpenBaoOrigin != platformLoginOrigin {
		return nil, dborderowner.ErrInvalid
	}
	return newBaoDatabaseV2ProviderCredentials(cfg)
}

func newBaoDatabaseV2ProviderCredentials(cfg BaoDatabaseV2ProviderCredentialsConfig) (*BaoDatabaseV2ProviderCredentials, error) {
	enrolled, query, observer := cfg.Enrollment, cfg.Query, cfg.Observer
	digest, err := DatabaseEnrollmentReceiptSHA256(enrolled)
	if err != nil || enrolled.Version != DatabaseEnrollmentKubernetesVersion || cfg.Confirm == nil || cfg.ConfirmFoundation == nil ||
		query.Scope != enrolled.Scope || query.Class != spec.DatabaseClassPostgresSmall || query.Generation != enrolled.Generation ||
		query.ServerSPKI == ([sha256.Size]byte{}) || query.ServerSPKI != observer.ServerSPKISHA256 ||
		query.Audit.DeviceID != databaseBindingAuditDevice || !jwsv1.ValidJTI(query.Audit.DeviceEpoch) ||
		query.Audit.Vault.Origin != observer.OpenBaoOrigin || !databaseDataProbeVaultMatchesScope(query.Audit.Vault, query.Scope) ||
		query.Audit.Vault.Namespace != enrolled.Namespace || query.Audit.NamespaceID != enrolled.NamespaceID ||
		query.Audit.MountAccessor != enrolled.BindingAccessor ||
		!databaseOfferMaterialPaths(observer.OpenBaoCAFile, observer.KubernetesTokenFile, observer.ReaderTokenFile,
			cfg.OfferTokenFile, cfg.AuditTokenFile) {
		return nil, dborderowner.ErrInvalid
	}
	const prefix = databaseBindingMount + "/data/"
	template := workloaddelivery.Reference{Path: query.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if !strings.HasPrefix(query.VaultPathPrefix, prefix) || query.VaultPathPrefix == prefix || !template.Valid() {
		return nil, dborderowner.ErrInvalid
	}
	parent := dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	return &BaoDatabaseV2ProviderCredentials{query: query, digest: digest, observer: observer,
		offerTokenFile: cfg.OfferTokenFile, auditTokenFile: cfg.AuditTokenFile,
		namespacePath: strings.TrimPrefix(databaseEnrollmentNamespacePath(enrolled.Namespace), parent),
		namespaceRole: enrolled.Kubernetes.NamespaceReadRole, mountRole: enrolled.Kubernetes.BindingMountReadRole,
		confirm: cfg.Confirm, foundation: cfg.ConfirmFoundation,
	}, nil
}

// ConfirmEnrollment combines the independent V2 OpenBao readback and live
// issuer policy and role observation with an unchanged SQL/WAL confirmation.
// The issuer policies cover the exact classes of per-order roles. This read
// can run before any order has been accepted.
func (c *BaoDatabaseV2ProviderCredentials) ConfirmEnrollment(ctx context.Context, query dbordereffect.OpenBaoProviderEnrollmentQuery) (
	dbordereffect.OpenBaoProviderEnrollmentObservation, error,
) {
	var none dbordereffect.OpenBaoProviderEnrollmentObservation
	if c == nil || query != c.query || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	before, err := c.current(ctx)
	if err != nil {
		return none, err
	}
	foundationUntil, err := c.confirmFoundation(ctx, before)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(before.ValidUntil, foundationUntil))
	defer expire()

	var verified BaoDatabaseEnrollmentVerifiedReadback
	var issuerUntil time.Time
	group, read := errgroup.WithContext(ctx)
	group.Go(func() error {
		var err error
		verified, err = c.observer.readKubernetesEnrollment(read, query.Scope, query.Generation)
		return err
	})
	group.Go(func() error {
		var err error
		issuerUntil, err = c.confirmIssuer(read)
		return err
	})
	if err := group.Wait(); err != nil {
		return none, err
	}
	digest, err := DatabaseEnrollmentReceiptSHA256(verified.Receipt)
	if err != nil || digest != c.digest || verified.OpenBaoServerSPKISHA256 != query.ServerSPKI {
		return none, dborderowner.ErrDenied
	}
	deadline, _ := ctx.Deadline()
	until := earlierDatabaseEnrollmentDeadline(deadline, earlierDatabaseEnrollmentDeadline(verified.ValidUntil, issuerUntil))
	ctx, finish := context.WithDeadline(ctx, until)
	defer finish()
	after, err := c.current(ctx)
	if err != nil || !after.sameAssignment(before) {
		return none, dborderowner.ErrUnavailable
	}
	foundationUntil, err = c.confirmFoundation(ctx, after)
	until = earlierDatabaseEnrollmentDeadline(until, earlierDatabaseEnrollmentDeadline(after.ValidUntil, foundationUntil))
	measured := time.Now()
	if err != nil || ctx.Err() != nil || !measured.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoProviderEnrollmentObservation{
		Query: query, MeasuredAt: measured.UTC(), ValidUntil: until.UTC(),
	}, nil
}

func (c *BaoDatabaseV2ProviderCredentials) confirmIssuer(ctx context.Context) (time.Time, error) {
	bao, err := c.openBao()
	if err != nil {
		return time.Time{}, err
	}
	defer bao.http.CloseIdleConnections()
	return bao.checkDatabaseOffer(ctx, c.projection(c.offerTokenFile))
}

func (c *BaoDatabaseV2ProviderCredentials) current(ctx context.Context) (DatabaseEnrollmentConfirmation, error) {
	return confirmDatabaseKubernetesEnrollment(ctx, c.confirm, c.query.Scope, c.query.Generation)
}

func (c *BaoDatabaseV2ProviderCredentials) confirmFoundation(ctx context.Context, assignment DatabaseEnrollmentConfirmation) (time.Time, error) {
	witness, err := c.foundation(ctx, c.query, c.digest, assignment)
	if err != nil || ctx.Err() != nil || !witness.ValidForProvider(c.query, c.digest, assignment, time.Now()) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return witness.ValidUntil(), nil
}

func (c *BaoDatabaseV2ProviderCredentials) openBao() (baoClient, error) {
	ca, err := readProjected(c.observer.OpenBaoCAFile)
	if err != nil {
		return baoClient{}, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(c.observer.OpenBaoOrigin, ca)
	if err == nil {
		bao.pinDatabaseEnrollmentServer(c.query.ServerSPKI)
	}
	return bao, err
}

func (c *BaoDatabaseV2ProviderCredentials) projection(tokenFile string) DatabaseOfferReadConfig {
	observer := c.observer
	return DatabaseOfferReadConfig{OpenBaoOrigin: observer.OpenBaoOrigin, OpenBaoCAFile: observer.OpenBaoCAFile,
		KubernetesTokenFile: observer.KubernetesTokenFile, OfferTokenFile: tokenFile, PodName: observer.PodName, PodUID: observer.PodUID}
}

// Credential accepts only the namespace record, binding mount or root
// audit-hash route expected by OpenBaoProviderProbe for this exact provider.
func (c *BaoDatabaseV2ProviderCredentials) Credential(ctx context.Context, query dbordereffect.OpenBaoProviderEnrollmentQuery, path, namespace string) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if c == nil || query != c.query {
		return none, dborderowner.ErrDenied
	}
	role := databaseOfferReaderIdentity()
	switch {
	case namespace == "" && path == databaseBindingAuditHashPath:
		return c.auditCredential(ctx)
	case namespace == dbordereffect.DatabaseEnrollmentParentNamespace && path == c.namespacePath:
		role.Name = c.namespaceRole
	case namespace == query.Audit.Vault.Namespace && path == "sys/mounts/"+query.Audit.Vault.KVMount:
		role.Name = c.mountRole
	default:
		return none, dborderowner.ErrDenied
	}
	return c.credential(ctx, role, DatabaseEnrollmentObserverAudience, c.observer.ReaderTokenFile, databaseEnrollmentAuthPrefix+"/login", path, namespace)
}

// AuditCredential supplies the independent root hash role for the native
// initial-binding issuer. Its input is the already verified enrollment.
func (c *BaoDatabaseV2ProviderCredentials) AuditCredential(ctx context.Context, native dbordereffect.OpenBaoBindingNativeEnrollment) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if c == nil || ctx == nil || native.Query.Source != c.query.Audit || native.Query.Claim.Target.Vault != c.query.Audit.Vault ||
		native.Enrollment.Generation != c.query.Generation || native.Enrollment.NamespaceID != c.query.Audit.NamespaceID ||
		native.Enrollment.MountAccessor != c.query.Audit.MountAccessor || !time.Now().Before(native.ValidUntil) {
		return none, dborderowner.ErrDenied
	}
	claim := native.Query.Claim
	intent := claim.Request.Intent
	key := intent.Order.Key
	address := key.Scope.Address
	names, err := dbordereffect.DatabaseEnrollmentNames(key.Scope, c.query.Generation)
	name, nameErr := names.OrderName(claim.Target.Binding.SourceID)
	source := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	if err != nil || nameErr != nil || name != native.Role || name != native.Policy || key.Scope != c.query.Scope ||
		intent.Operation != dborderowner.CreateBinding || !databaseidentity.ValidRequestID(key.RequestID) ||
		!jwsv1.ValidJTI(intent.Order.AttemptID) || !jwsv1.ValidJTI(intent.Order.DecisionID) ||
		!jwsv1.ValidJTI(claim.Request.RequestID) || claim.Target.Binding.SourceID != source ||
		claim.Target.Binding.LogicalVersion != "initial" || claim.Target.Binding.Reference.Version != "1" ||
		claim.Target.Binding.Reference.Path != c.query.VaultPathPrefix+"/"+source {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, native.ValidUntil)
	defer cancel()
	return c.auditCredential(ctx)
}

func (c *BaoDatabaseV2ProviderCredentials) auditCredential(ctx context.Context) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	return c.credential(ctx, databaseBindingAuditHashIdentity(), DatabaseBindingAuditAudience, c.auditTokenFile,
		"auth/"+FoundationAuthMount+"/login", databaseBindingAuditHashPath, "")
}

func (c *BaoDatabaseV2ProviderCredentials) credential(ctx context.Context, role FoundationRole, audience, tokenFile, login, path, namespace string) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	fact, err := c.current(ctx)
	if err != nil {
		return none, err
	}
	foundationUntil, err := c.confirmFoundation(ctx, fact)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(fact.ValidUntil, foundationUntil))
	defer expire()
	credential, accountUID, until, err := c.projection(tokenFile).projectedReader(ctx, audience)
	if err != nil {
		return none, err
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	bao, err := c.openBao()
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	token, expiry, err := bao.loginDatabaseControllerBatch(ctx, login, credential, accountUID, role)
	until = earlierDatabaseEnrollmentDeadline(until, expiry)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	ctx, tokenExpiry := context.WithDeadline(ctx, until)
	defer tokenExpiry()
	after, err := c.current(ctx)
	if err != nil || !after.sameAssignment(fact) {
		return none, dborderowner.ErrUnavailable
	}
	foundationUntil, err = c.confirmFoundation(ctx, after)
	until = earlierDatabaseEnrollmentDeadline(until, earlierDatabaseEnrollmentDeadline(after.ValidUntil, foundationUntil))
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Path: path, Namespace: namespace, ExpiresAt: until.UTC()}, nil
}
