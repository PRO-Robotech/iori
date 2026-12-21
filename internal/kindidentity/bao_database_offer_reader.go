// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	DatabaseOfferReaderRole       = "iori-database-offer-reader"
	DatabaseOfferReaderAudience   = "iori://kind/" + DatabaseOfferReaderRole
	databaseOfferReaderTTL        = dborderowner.DatabaseProviderProbeLifetime
	databaseOfferReaderTTLSeconds = int(databaseOfferReaderTTL / time.Second)
)

func databaseOfferReaderIdentity() FoundationRole {
	return FoundationRole{Name: DatabaseOfferReaderRole, Namespace: "prt-iori", ServiceAccount: "iori-controller"}
}

func planDatabaseOfferReader(issuers databaseEnrollmentIssuers) (DatabaseEnrollmentKubernetesRole, error) {
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace + "/"
	paths := make(map[string]databaseEnrollmentACL, 6)
	for _, authority := range [...]DatabaseEnrollmentKubernetesRole{issuers.policy, issuers.binding} {
		paths[strings.TrimPrefix(authority.PolicyPath, parent)] = databaseEnrollmentRead()
		paths[strings.TrimPrefix(authority.RolePath, parent)] = databaseEnrollmentRead()
	}
	paths["sys/policies/acl/"+DatabaseOfferReaderRole] = databaseEnrollmentRead()
	paths["auth/"+FoundationAuthMount+"/role/"+DatabaseOfferReaderRole] = databaseEnrollmentRead()
	role, err := newDatabaseEnrollmentKubernetesRole(DatabaseOfferReaderRole, paths)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, err
	}
	identity := databaseOfferReaderIdentity()
	parameters := databaseEnrollmentKubernetesParameters(role.Name, DatabaseOfferReaderAudience)
	parameters["bound_service_account_names"] = identity.ServiceAccount
	parameters["bound_service_account_namespaces"] = identity.Namespace
	parameters["token_ttl"] = databaseOfferReaderTTL.String()
	parameters["token_max_ttl"] = databaseOfferReaderTTL.String()
	role.RoleBody, err = json.Marshal(parameters)
	return role, err
}

func (b baoClient) configureDatabaseOfferReader(ctx context.Context, token string, issuers databaseEnrollmentIssuers) error {
	reader, err := planDatabaseOfferReader(issuers)
	if err != nil {
		return err
	}
	// Confirm any preexisting role before creating the ACL that activates it.
	role, err := b.readDatabaseEnrollmentRecord(ctx, token, reader.RolePath)
	if err != nil || (role != nil && !matchesDatabaseOfferReaderRole(role)) {
		return errors.Join(errors.New("OpenBao database offer reader role differs from the exact plan"), err)
	}
	writer := databaseEnrollmentClient{baoClient: b}
	if _, err := writer.ensureDatabaseEnrollmentRecord(ctx, token, token, reader.PolicyPath, reader.PolicyPath, reader.PolicyBody,
		func(data map[string]any) bool { return matchesDatabaseEnrollmentPolicy(data, reader) }); err != nil {
		return err
	}
	if _, err := writer.ensureDatabaseEnrollmentRecord(ctx, token, token, reader.RolePath, reader.RolePath, reader.RoleBody,
		matchesDatabaseOfferReaderRole); err != nil {
		return err
	}
	return b.checkDatabaseOfferReader(ctx, token, reader)
}

func (b baoClient) checkDatabaseOfferReader(ctx context.Context, token string, reader DatabaseEnrollmentKubernetesRole) error {
	if err := b.checkDatabaseEnrollmentPolicy(ctx, token, reader); err != nil {
		return err
	}
	role, err := b.readDatabaseEnrollmentRecord(ctx, token, reader.RolePath)
	if err != nil || !matchesDatabaseOfferReaderRole(role) {
		return errors.Join(errors.New("OpenBao database offer reader role differs from the exact plan"), err)
	}
	return nil
}

func matchesDatabaseOfferReaderRole(data map[string]any) bool {
	expected := baoAuditRole{role: databaseOfferReaderIdentity(), audience: DatabaseOfferReaderAudience, ttl: databaseOfferReaderTTLSeconds}
	return len(expected.differentFields(data)) == 0
}

// DatabaseOfferReadConfig pins the trusted installation's OpenBao endpoint and
// Pod identity. The two JWTs come from distinct, rotating Pod projections.
type DatabaseOfferReadConfig struct {
	OpenBaoOrigin, OpenBaoCAFile        string
	KubernetesTokenFile, OfferTokenFile string
	PodName, PodUID                     string
}

// CheckBaoDatabaseOffer reads the two installation issuer authorities using a
// dedicated parent-namespace reader before the first Environment enrollment.
// The batch token is local to the check and expires within the probe budget.
func CheckBaoDatabaseOffer(ctx context.Context, cfg DatabaseOfferReadConfig) (time.Time, error) {
	if cfg.OpenBaoOrigin != platformLoginOrigin {
		return time.Time{}, errors.New("invalid OpenBao database offer HTTPS origin")
	}
	return checkBaoDatabaseOffer(ctx, cfg)
}

func checkBaoDatabaseOffer(ctx context.Context, cfg DatabaseOfferReadConfig) (time.Time, error) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, errors.New("invalid OpenBao database offer endpoint or context")
	}
	if !databaseOfferMaterialPaths(cfg.OpenBaoCAFile, cfg.KubernetesTokenFile, cfg.OfferTokenFile) {
		return time.Time{}, errors.New("invalid OpenBao database offer projection paths")
	}
	ca, err := readProjected(cfg.OpenBaoCAFile)
	if err != nil {
		return time.Time{}, errors.New("could not read OpenBao database offer TLS root CA")
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, ca)
	if err != nil {
		return time.Time{}, err
	}
	defer bao.http.CloseIdleConnections()
	return bao.checkDatabaseOffer(ctx, cfg)
}

func databaseOfferMaterialPaths(paths ...string) bool {
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || seen[path] {
			return false
		}
		seen[path] = true
	}
	return true
}

func (b baoClient) checkDatabaseOffer(ctx context.Context, cfg DatabaseOfferReadConfig) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, databaseOfferReaderTTL)
	defer cancel()
	credential, uid, until, err := cfg.projectedReader(ctx, DatabaseOfferReaderAudience)
	if err != nil {
		return time.Time{}, err
	}
	ctx, expire := context.WithDeadline(ctx, until)
	defer expire()
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		return time.Time{}, err
	}
	reader, err := planDatabaseOfferReader(issuers)
	if err != nil {
		return time.Time{}, err
	}
	token, expiry, err := b.loginDatabaseOfferReader(ctx, credential, uid)
	if err != nil {
		return time.Time{}, err
	}
	until = earlierDatabaseEnrollmentDeadline(until, expiry)
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	if err := b.checkDatabaseOfferReader(ctx, token, reader); err != nil {
		return time.Time{}, err
	}
	if err := b.checkDatabaseEnrollmentIssuers(ctx, token, issuers); err != nil {
		return time.Time{}, err
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return time.Time{}, err
	}
	return until.UTC(), nil
}

func (cfg DatabaseOfferReadConfig) projectedReader(ctx context.Context, audience string) (string, string, time.Time, error) {
	return cfg.projectedReaderFor(ctx, audience, databaseOfferReaderIdentity())
}

// readDatabaseRoleToken checks the projected role identity before sending
// the JWT to OpenBao. Kubernetes Auth remains the issuer verifier.
func readDatabaseRoleToken(path, audience string, identity FoundationRole, podName, podUID string) (string, databaseTokenClaims, error) {
	if len(podName) > 253 || !jwsv1.ValidJTI(podUID) {
		return "", databaseTokenClaims{}, errDatabaseKubernetesToken
	}
	for label := range strings.SplitSeq(podName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return "", databaseTokenClaims{}, errDatabaseKubernetesToken
		}
	}
	credential, projected, err := readPodCredential(path, audience, identity, podName, podUID)
	if err != nil || projected.expiresAt-projected.issuedAt > databaseKubernetesTokenLifetime {
		return "", databaseTokenClaims{}, errDatabaseKubernetesToken
	}
	return credential, projected, nil
}

func (cfg DatabaseOfferReadConfig) projectedReaderFor(ctx context.Context, audience string, identity FoundationRole) (string, string, time.Time, error) {
	credential, projected, err := readDatabaseRoleToken(cfg.OfferTokenFile, audience, identity, cfg.PodName, cfg.PodUID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	_, base, err := readPodCredential(cfg.KubernetesTokenFile, kubernetesIssuer, identity, cfg.PodName, cfg.PodUID)
	if err != nil || projected.accountUID != base.accountUID {
		return "", "", time.Time{}, errDatabaseKubernetesToken
	}
	until, _ := ctx.Deadline()
	for _, expiry := range [...]int64{base.expiresAt, projected.expiresAt} {
		until = earlierDatabaseEnrollmentDeadline(until, time.Unix(expiry, 0))
	}
	return credential, projected.accountUID, until, nil
}

func (b baoClient) loginDatabaseOfferReader(ctx context.Context, credential, accountUID string) (string, time.Time, error) {
	return b.loginDatabaseControllerReader(ctx, credential, accountUID, databaseOfferReaderIdentity())
}

func (b baoClient) loginDatabaseControllerReader(ctx context.Context, credential, accountUID string, identity FoundationRole) (string, time.Time, error) {
	return b.loginDatabaseControllerBatch(ctx, databaseEnrollmentAuthPrefix+"/login", credential, accountUID, identity)
}

func (b baoClient) loginDatabaseControllerBatch(ctx context.Context, path, credential, accountUID string, identity FoundationRole) (string, time.Time, error) {
	return b.loginKubernetesBatch(ctx, path, credential, accountUID, identity, databaseOfferReaderTTL)
}

func decodeDatabaseOfferReaderLogin(raw []byte, accountUID string) (string, time.Duration, bool) {
	return decodeDatabaseControllerLogin(raw, accountUID, databaseOfferReaderIdentity())
}

func decodeDatabaseControllerLogin(raw []byte, accountUID string, identity FoundationRole) (string, time.Duration, bool) {
	return decodeKubernetesBatchLogin(raw, accountUID, identity, databaseOfferReaderTTL)
}
