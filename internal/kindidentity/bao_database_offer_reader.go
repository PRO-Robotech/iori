// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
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

func (cfg DatabaseOfferReadConfig) projectedReaderFor(ctx context.Context, audience string, identity FoundationRole) (string, string, time.Time, error) {
	if len(cfg.PodName) > 253 || !jwsv1.ValidJTI(cfg.PodUID) {
		return "", "", time.Time{}, errDatabaseKubernetesToken
	}
	for label := range strings.SplitSeq(cfg.PodName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return "", "", time.Time{}, errDatabaseKubernetesToken
		}
	}
	_, base, err := cfg.readTokenFor(cfg.KubernetesTokenFile, kubernetesIssuer, identity)
	if err != nil {
		return "", "", time.Time{}, err
	}
	credential, projected, err := cfg.readTokenFor(cfg.OfferTokenFile, audience, identity)
	if err != nil || projected.accountUID != base.accountUID || projected.expiresAt-projected.issuedAt > databaseKubernetesTokenLifetime {
		return "", "", time.Time{}, errDatabaseKubernetesToken
	}
	until, _ := ctx.Deadline()
	for _, expiry := range [...]int64{base.expiresAt, projected.expiresAt} {
		until = earlierDatabaseEnrollmentDeadline(until, time.Unix(expiry, 0))
	}
	return credential, projected.accountUID, until, nil
}

func (cfg DatabaseOfferReadConfig) readTokenFor(path, audience string, identity FoundationRole) (string, databaseTokenClaims, error) {
	var none databaseTokenClaims
	raw, err := readProjected(path)
	defer clear(raw)
	if err != nil {
		return "", none, errDatabaseKubernetesToken
	}
	credential := strings.TrimSpace(string(raw))
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	if err != nil || actor.Namespace != identity.Namespace || actor.ServiceAccount != identity.ServiceAccount ||
		actor.PodName != cfg.PodName || actor.PodUID != cfg.PodUID || !jwsv1.ValidJTI(actor.UID) {
		return "", none, errDatabaseKubernetesToken
	}
	_, encoded, _ := strings.Cut(credential, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	payload, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(payload)
	if err != nil {
		return "", none, errDatabaseKubernetesToken
	}
	claims, err := nativecreate.DecodeObject(payload)
	iat, nbf, exp := databaseTokenInteger(claims["iat"]), databaseTokenInteger(claims["nbf"]), databaseTokenInteger(claims["exp"])
	now := time.Now()
	latest := now.Add(databaseKubernetesClockSkew).Unix()
	if err != nil || claims["iss"] != kubernetesIssuer || !databaseTokenAudience(claims["aud"], audience) ||
		iat <= 0 || iat > latest || nbf < iat || nbf > latest || exp <= now.Unix() || exp <= nbf || exp > jwsv1.MaxSafeEpoch {
		return "", none, errDatabaseKubernetesToken
	}
	return credential, databaseTokenClaims{issuedAt: iat, expiresAt: exp, accountUID: actor.UID}, nil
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

func (b baoClient) loginKubernetesBatch(ctx context.Context, path, credential, accountUID string, identity FoundationRole,
	maxTTL time.Duration,
) (string, time.Time, error) {
	if err := databaseEnrollmentContextErr(ctx); err != nil {
		return "", time.Time{}, err
	}
	body, err := json.Marshal(map[string]string{"role": identity.Name, "jwt": credential})
	if err != nil {
		return "", time.Time{}, errors.New("could not encode OpenBao Kubernetes login")
	}
	defer clear(body)
	var raw json.RawMessage
	defer func() { clear(raw) }()
	started := time.Now()
	if err := b.call(ctx, http.MethodPost, path, "", body, &raw); err != nil {
		return "", time.Time{}, err
	}
	token, ttl, ok := decodeKubernetesBatchLogin(raw, accountUID, identity, maxTTL)
	if !ok {
		return "", time.Time{}, errors.New("OpenBao Kubernetes login returned unexpected authority")
	}
	expiry := started.Add(ttl)
	if err := checkDatabaseEnrollmentDeadline(ctx, expiry); err != nil {
		return "", time.Time{}, err
	}
	return token, expiry, nil
}

func decodeDatabaseOfferReaderLogin(raw []byte, accountUID string) (string, time.Duration, bool) {
	return decodeDatabaseControllerLogin(raw, accountUID, databaseOfferReaderIdentity())
}

func decodeDatabaseControllerLogin(raw []byte, accountUID string, identity FoundationRole) (string, time.Duration, bool) {
	return decodeKubernetesBatchLogin(raw, accountUID, identity, databaseOfferReaderTTL)
}

func decodeKubernetesBatchLogin(raw []byte, accountUID string, identity FoundationRole, maxTTL time.Duration) (string, time.Duration, bool) {
	response, err := nativecreate.DecodeObject(raw)
	auth, _ := response["auth"].(map[string]any)
	metadata, _ := auth["metadata"].(map[string]any)
	token, _ := auth["client_token"].(string)
	entity, _ := auth["entity_id"].(string)
	seconds := databaseTokenInteger(auth["lease_duration"])
	external, hasExternal := auth["external_namespace_policies"].(map[string]any)
	if err != nil || response["wrap_info"] != nil || response["errors"] != nil || response["data"] != nil ||
		(response["mount_type"] != nil && response["mount_type"] != "kubernetes") || !databaseDataEmptyArray(response["warnings"]) ||
		len(token) > 16<<10 || !databaseDataProbeToken.MatchString(token) ||
		(!strings.HasPrefix(token, "hvb.") && !strings.HasPrefix(token, "b.")) || !jwsv1.ValidID(entity) ||
		auth["accessor"] != "" || auth["token_type"] != FoundationTokenType || auth["renewable"] != false || auth["orphan"] != true ||
		auth["num_uses"] != json.Number("0") || (auth["external_namespace_policies"] != nil && (!hasExternal || len(external) != 0)) ||
		seconds <= 0 || seconds > int64(maxTTL/time.Second) || auth["mfa_requirement"] != nil ||
		!baoAuditSingleton(auth["policies"], identity.Name) || !baoAuditSingleton(auth["token_policies"], identity.Name) ||
		!databaseDataEmptyArray(auth["identity_policies"]) || metadata["role"] != identity.Name ||
		metadata["service_account_name"] != identity.ServiceAccount || metadata["service_account_namespace"] != identity.Namespace ||
		metadata["service_account_uid"] != accountUID {
		return "", 0, false
	}
	return token, time.Duration(seconds) * time.Second, true
}
