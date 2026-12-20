// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const databaseEnrollmentReconcileTimeout = 25 * time.Second

// DatabaseEnrollmentConfirmation represents one fresh read of the authoritative
// Environment and current assignment, including independent WAL confirmation.
// ObservedAt records completion of those reads during the callback invocation.
// ValidUntil bounds the assignment and WAL observation's joint validity.
type DatabaseEnrollmentConfirmation struct {
	Scope                dborderowner.Scope
	EnrollmentGeneration string
	AssignmentID         string
	AssignmentGeneration int64
	AssignmentRevision   int64
	// The publication coordinator also binds the Kaname workload identity.
	// Environment bootstrap may precede federation and has no workload pair.
	WorkloadServiceAccountID string
	WorkloadClientID         string
	// WriterSessionID distinguishes two publication lifetimes for the same assignment.
	WriterSessionID string
	WALGeneration   uint64
	ObservedAt      time.Time
	ValidUntil      time.Time
}

// DatabaseEnrollmentKubernetesJWT obtains a role-audience JWT under a fresh
// observation of the pinned assignment. The returned deadline bounds use of
// that JWT for login and must include the lifetime of the fresh observation.
type DatabaseEnrollmentKubernetesJWT func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error)

type DatabaseEnrollmentReconcileConfig struct {
	OpenBaoOrigin    string
	TLSCA            []byte
	Anchors          map[string]string
	ServerSPKISHA256 [sha256.Size]byte
	// Confirm performs a new authoritative read for the exact scope and
	// independently verifies its active assignment through WAL.
	Confirm func(context.Context, dborderowner.Scope, string) (DatabaseEnrollmentConfirmation, error)
	// KubernetesJWT supplies the controller's projected, role-audience
	// credential. OpenBao does the Kubernetes TokenReview and issues its own
	// short batch token. Obtain this JWT through the trusted installation.
	KubernetesJWT DatabaseEnrollmentKubernetesJWT
}

// ReconcileBaoDatabaseEnrollment publishes an in-memory public receipt after
// confirming the exact scope on both sides of the OpenBao operation. The
// installation's trusted authority supplies the planned scope delegation.
func ReconcileBaoDatabaseEnrollment(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig,
	desired DatabaseEnrollmentDesired,
) (DatabaseEnrollmentReceipt, error) {
	bao, err := newDatabaseEnrollmentBao(ctx, cfg)
	if err != nil {
		return DatabaseEnrollmentReceipt{}, err
	}
	defer bao.http.CloseIdleConnections()
	return reconcileBaoDatabaseEnrollment(ctx, bao, cfg, desired)
}

func newDatabaseEnrollmentBao(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig) (baoClient, error) {
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || cfg.KubernetesJWT == nil {
		return baoClient{}, errors.New("OpenBao database enrollment requires live scope and Kubernetes authorities")
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, cfg.TLSCA)
	if err != nil {
		return baoClient{}, err
	}
	if cfg.ServerSPKISHA256 != ([sha256.Size]byte{}) {
		bao.pinDatabaseEnrollmentServer(cfg.ServerSPKISHA256)
	}
	return bao, nil
}

func (b baoClient) pinDatabaseEnrollmentServer(pin [sha256.Size]byte) {
	b.http.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
}

func databaseEnrollmentBao(configuredOrigin string, tlsCA []byte) (baoClient, error) {
	var none baoClient
	origin, err := url.Parse(configuredOrigin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		configuredOrigin != "https://"+origin.Host || origin.Host[len(origin.Host)-1] == ':' {
		return none, errors.New("invalid OpenBao database enrollment HTTPS origin")
	}
	roots, err := openBaoCARoots(tlsCA, time.Now())
	if err != nil {
		return none, err
	}
	client := newAPIClient(roots, origin.Hostname())
	return baoClient{origin: configuredOrigin, http: client}, nil
}

func reconcileBaoDatabaseEnrollment(ctx context.Context, bao baoClient, cfg DatabaseEnrollmentReconcileConfig,
	desired DatabaseEnrollmentDesired,
) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	names, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		return none, err
	}
	issuer := databaseEnrollmentIssuer(cfg.Anchors)
	if issuer == nil {
		return none, errors.New("invalid native D5 certificate issuer")
	}
	roles, err := databaseEnrollmentRoles(names, desired.Certificates, issuer)
	if err != nil {
		return none, err
	}
	delegation, err := databaseEnrollmentDelegation(names, roles)
	if err != nil {
		return none, err
	}

	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	before, err := confirmDatabaseEnrollment(ctx, cfg, desired)
	if err != nil {
		return none, err
	}
	ctx, stop := context.WithDeadline(ctx, before.ValidUntil)
	defer stop()
	checkCurrent := databaseEnrollmentCurrentCheck(cfg, desired, before)

	if err := bao.confirmDatabaseEnrollmentIssuer(ctx, "", issuer); err != nil {
		return none, err
	}
	reader, writer := delegation.Reader, delegation.Writer
	readToken, readExpiry, err := bao.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before, reader)
	if err != nil {
		return none, err
	}
	writeToken, writeExpiry, err := bao.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before, writer)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readExpiry, writeExpiry))
	defer expire()
	verifyDelegation := func() error {
		for _, role := range []DatabaseEnrollmentKubernetesRole{reader, writer} {
			if err := bao.checkDatabaseEnrollmentAuthority(ctx, readToken, role); err != nil {
				return err
			}
		}
		return nil
	}
	if err := verifyDelegation(); err != nil {
		return none, err
	}
	receipt, err := (databaseEnrollmentClient{baoClient: bao, checkWrite: checkCurrent}).provision(
		ctx, readToken, writeToken, desired, names, issuer)
	if err != nil {
		return none, err
	}
	if err := verifyDelegation(); err != nil {
		return none, err
	}
	if err := bao.confirmDatabaseEnrollmentIssuer(ctx, "", issuer); err != nil {
		return none, err
	}
	if _, err := checkCurrent(ctx); err != nil {
		return none, err
	}
	return receipt, nil
}

func databaseEnrollmentCurrentCheck(cfg DatabaseEnrollmentReconcileConfig, desired DatabaseEnrollmentDesired,
	before DatabaseEnrollmentConfirmation,
) func(context.Context) (time.Time, error) {
	return func(ctx context.Context) (time.Time, error) {
		fresh, err := confirmDatabaseEnrollment(ctx, cfg, desired)
		if err != nil {
			return time.Time{}, err
		}
		if !fresh.sameAssignment(before) {
			return time.Time{}, errors.New("OpenBao database enrollment assignment or WAL generation changed")
		}
		return fresh.ValidUntil, ctx.Err()
	}
}

func earlierDatabaseEnrollmentDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func checkDatabaseEnrollmentDeadline(ctx context.Context, until time.Time) error {
	if !time.Now().Before(until) {
		return context.DeadlineExceeded
	}
	return databaseEnrollmentContextErr(ctx)
}

func databaseEnrollmentContextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func confirmDatabaseEnrollment(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig,
	desired DatabaseEnrollmentDesired,
) (DatabaseEnrollmentConfirmation, error) {
	if err := ctx.Err(); err != nil {
		return DatabaseEnrollmentConfirmation{}, err
	}
	start := time.Now()
	fact, err := cfg.Confirm(ctx, desired.Scope, desired.Generation)
	now := time.Now()
	if err != nil || ctx.Err() != nil || !fact.valid(desired.Scope, desired.Generation, start, now) {
		return DatabaseEnrollmentConfirmation{}, errors.Join(errors.New("OpenBao database enrollment needs a fresh WAL-confirmed Environment assignment"), ctx.Err())
	}
	return fact, nil
}

func (fact DatabaseEnrollmentConfirmation) sameAssignment(other DatabaseEnrollmentConfirmation) bool {
	return fact.Scope == other.Scope && fact.EnrollmentGeneration == other.EnrollmentGeneration &&
		fact.AssignmentID == other.AssignmentID && fact.AssignmentGeneration == other.AssignmentGeneration &&
		fact.AssignmentRevision == other.AssignmentRevision && fact.WALGeneration == other.WALGeneration &&
		fact.WorkloadServiceAccountID == other.WorkloadServiceAccountID && fact.WorkloadClientID == other.WorkloadClientID &&
		fact.WriterSessionID == other.WriterSessionID
}

func (fact DatabaseEnrollmentConfirmation) valid(scope dborderowner.Scope, generation string, start, now time.Time) bool {
	return fact.Scope == scope && fact.EnrollmentGeneration == generation && jwsv1.ValidID(fact.AssignmentID) &&
		fact.AssignmentGeneration > 0 && fact.AssignmentRevision > 0 && fact.WALGeneration > 0 &&
		!fact.ObservedAt.Before(start) && !fact.ObservedAt.After(now) && now.Before(fact.ValidUntil)
}

func (b baoClient) loginDatabaseEnrollment(ctx context.Context, kubernetesJWT DatabaseEnrollmentKubernetesJWT,
	before DatabaseEnrollmentConfirmation, role DatabaseEnrollmentKubernetesRole,
) (string, time.Time, error) {
	credential, until, err := kubernetesJWT(ctx, role.Name, role.Audience, before)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return "", time.Time{}, errors.New("OpenBao database enrollment requires fresh Kubernetes login authorization")
	}
	return b.loginDatabaseEnrollmentRole(ctx, role, credential, until)
}

func (b baoClient) loginDatabaseEnrollmentRole(ctx context.Context, role DatabaseEnrollmentKubernetesRole,
	credential string, until time.Time,
) (string, time.Time, error) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	actor, actorErr := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	auditor := FoundationAuditor()
	if actorErr != nil || ctx.Err() != nil || actor.Namespace != auditor.Namespace || actor.ServiceAccount != auditor.ServiceAccount {
		return "", time.Time{}, errors.New("OpenBao database enrollment requires the platform controller's projected Kubernetes credential")
	}
	body, err := json.Marshal(map[string]string{"role": role.Name, "jwt": credential})
	if err != nil {
		return "", time.Time{}, errors.New("could not encode OpenBao database Kubernetes login")
	}
	defer clear(body)
	var response struct {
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
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return "", time.Time{}, err
	}
	attempt := time.Now()
	if err := b.call(ctx, http.MethodPost, databaseEnrollmentAuthPrefix+"/login", "", body, &response); err != nil {
		return "", time.Time{}, err
	}
	auth := response.Auth
	if auth.Token == "" || auth.Type != FoundationTokenType || auth.Renewable ||
		auth.TTL <= 0 || auth.TTL > DatabaseEnrollmentAuthorizationTTLSeconds || !jwsv1.ValidID(auth.Entity) ||
		!slices.Equal(auth.Policies, []string{role.Name}) || !slices.Equal(auth.TokenPolicies, []string{role.Name}) || len(auth.IdentityPolicies) != 0 ||
		auth.Metadata["role"] != role.Name || auth.Metadata["service_account_namespace"] != auditor.Namespace ||
		auth.Metadata["service_account_name"] != auditor.ServiceAccount || auth.Metadata["service_account_uid"] != actor.UID {
		return "", time.Time{}, errors.New("OpenBao database Kubernetes login returned unexpected authority")
	}
	expiry := attempt.Add(time.Duration(auth.TTL) * time.Second)
	if checkDatabaseEnrollmentDeadline(ctx, expiry) != nil {
		return "", time.Time{}, errors.New("OpenBao database authorization expired")
	}
	return auth.Token, expiry, nil
}

func (b baoClient) checkDatabaseEnrollmentAuthority(ctx context.Context, token string, role DatabaseEnrollmentKubernetesRole) error {
	if err := b.checkDatabaseEnrollmentPolicy(ctx, token, role); err != nil {
		return err
	}
	data, err := b.readDatabaseEnrollmentRecord(ctx, token, role.RolePath)
	if err != nil || !matchesDatabaseEnrollmentKubernetesRole(data, role) {
		return errors.Join(errors.New("OpenBao database Kubernetes role differs from the exact scope plan"), err)
	}
	return nil
}

func (b baoClient) checkDatabaseEnrollmentPolicy(ctx context.Context, token string, role DatabaseEnrollmentKubernetesRole) error {
	data, err := b.readDatabaseEnrollmentRecord(ctx, token, role.PolicyPath)
	if err != nil || !matchesDatabaseEnrollmentPolicy(data, role) {
		return errors.Join(errors.New("OpenBao database delegated policy differs from the exact scope plan"), err)
	}
	return nil
}

func matchesDatabaseEnrollmentPolicy(data map[string]any, role DatabaseEnrollmentKubernetesRole) bool {
	var expected struct {
		Policy string `json:"policy"`
	}
	return json.Unmarshal(role.PolicyBody, &expected) == nil && expected.Policy != "" &&
		data["name"] == role.Name && data["policy"] == expected.Policy && data["cas_required"] == true
}

func matchesDatabaseEnrollmentKubernetesRole(data map[string]any, role DatabaseEnrollmentKubernetesRole) bool {
	controller := FoundationAuditor()
	controller.Name = role.Name
	configuration := baoAuditRole{role: controller, audience: role.Audience, ttl: DatabaseEnrollmentAuthorizationTTLSeconds}
	return len(configuration.differentFields(data)) == 0
}
