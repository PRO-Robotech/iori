// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type DatabaseCurrentBindingPurpose string

const (
	DatabaseCurrentBindingValues   DatabaseCurrentBindingPurpose = "values"
	DatabaseCurrentBindingMetadata DatabaseCurrentBindingPurpose = "metadata"
	DatabaseCurrentBindingAudit    DatabaseCurrentBindingPurpose = "audit"

	DatabaseCurrentValuesAudience   = "iori://kind/iori-database-current-values"
	DatabaseCurrentMetadataAudience = "iori://kind/iori-database-current-metadata"
	DatabaseCurrentAuditAudience    = "iori://kind/iori-database-current-audit"
	databaseCurrentValuesRolePrefix = "iori-db-current-values-"
	databaseCurrentMetaRolePrefix   = "iori-db-current-meta-"
	databaseCurrentAuditRole        = "iori-database-current-audit"
)

// DatabaseCurrentBindingTarget identifies one exact order and physical
// binding. Policy creation and native login derive the same routes from it.
type DatabaseCurrentBindingTarget struct {
	Order      dborderowner.EffectOrder
	Vault      vaultkv.Endpoint
	Binding    dborderowner.Binding
	Enrollment databaseidentity.OpenBaoEnrollment
	ServerSPKI [sha256.Size]byte
}

type databaseCurrentBindingProfile struct {
	identity FoundationRole
	audience string
	prefix   string
	uses     int
}

func databaseCurrentBindingProfileFor(purpose DatabaseCurrentBindingPurpose) (databaseCurrentBindingProfile, bool) {
	switch purpose {
	case DatabaseCurrentBindingValues:
		actor := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-proxy"}
		return databaseCurrentBindingProfile{actor, DatabaseCurrentValuesAudience, databaseCurrentValuesRolePrefix, 1}, true
	case DatabaseCurrentBindingMetadata:
		actor := FoundationRole{Namespace: "prt-iori", ServiceAccount: "iori-openbao-binding-lease"}
		return databaseCurrentBindingProfile{actor, DatabaseCurrentMetadataAudience, databaseCurrentMetaRolePrefix, 1}, true
	case DatabaseCurrentBindingAudit:
		actor := FoundationAuditor()
		actor.Name = databaseCurrentAuditRole
		return databaseCurrentBindingProfile{identity: actor, audience: DatabaseCurrentAuditAudience, uses: 3}, true
	default:
		return databaseCurrentBindingProfile{}, false
	}
}

func (p databaseCurrentBindingProfile) parameters(name string) map[string]string {
	body := databaseEnrollmentKubernetesParameters(name, p.audience)
	body["bound_service_account_names"] = p.identity.ServiceAccount
	body["bound_service_account_namespaces"] = p.identity.Namespace
	body["token_type"] = "service"
	body["token_num_uses"] = strconv.Itoa(p.uses)
	body["token_ttl"] = databaseOfferReaderTTL.String()
	body["token_max_ttl"] = databaseOfferReaderTTL.String()
	body["token_explicit_max_ttl"] = databaseOfferReaderTTL.String()
	return body
}

func (t DatabaseCurrentBindingTarget) role(purpose DatabaseCurrentBindingPurpose) (databaseCurrentBindingProfile, string, string, error) {
	var none databaseCurrentBindingProfile
	p, ok := databaseCurrentBindingProfileFor(purpose)
	key, binding, vault := t.Order.Key, t.Binding, t.Vault
	address := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	if !ok || !databaseDataProbeVaultMatchesScope(vault, key.Scope) || !t.Enrollment.Valid() ||
		!databaseidentity.ValidRequestID(key.RequestID) || !jwsv1.ValidJTI(t.Order.AttemptID) || !jwsv1.ValidJTI(t.Order.DecisionID) ||
		binding.SourceID != source || binding.LogicalVersion != "initial" || binding.Reference.Version != "1" ||
		binding.Reference.Path != vault.KVMount+"/data/orders/"+source || !binding.Reference.Valid() {
		return none, "", "", dborderowner.ErrDenied
	}
	if purpose == DatabaseCurrentBindingAudit {
		return p, databaseBindingAuditHashPath, "", nil
	}
	path := binding.Reference.Path
	if purpose == DatabaseCurrentBindingMetadata {
		path = vault.KVMount + "/metadata/orders/" + source
	}
	_, child, _ := strings.Cut(vault.Namespace, "/")
	literal := child + "/" + path
	id := sha256.Sum256([]byte(strings.Join([]string{"iori/database/openbao/current-binding/v2", vault.Namespace,
		t.Enrollment.Generation, t.Enrollment.NamespaceID, t.Enrollment.MountAccessor, t.Order.AttemptID, t.Order.DecisionID, literal}, "\x00")))
	p.identity.Name = p.prefix + hex.EncodeToString(id[:16])
	return p, path, literal, nil
}

// ValidateDatabaseCurrentBindingTarget checks the public route without
// authenticating or issuing a native credential.
func ValidateDatabaseCurrentBindingTarget(target DatabaseCurrentBindingTarget, purpose DatabaseCurrentBindingPurpose) (string, error) {
	_, path, _, err := target.role(purpose)
	return path, err
}

func databaseCurrentBindingRoles(target DatabaseCurrentBindingTarget) ([]DatabaseEnrollmentKubernetesRole, error) {
	roles := make([]DatabaseEnrollmentKubernetesRole, 0, 2)
	for _, purpose := range [...]DatabaseCurrentBindingPurpose{DatabaseCurrentBindingValues, DatabaseCurrentBindingMetadata} {
		p, _, path, err := target.role(purpose)
		if err != nil {
			return nil, err
		}
		role, err := newDatabaseEnrollmentKubernetesRole(p.identity.Name, map[string]databaseEnrollmentACL{path: databaseEnrollmentRead()})
		if err != nil {
			return nil, err
		}
		role.Audience = p.audience
		role.RoleBody, err = json.Marshal(p.parameters(p.identity.Name))
		if err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	return roles, nil
}

func databaseCurrentBindingProfileForRole(name string) (databaseCurrentBindingProfile, bool) {
	for _, purpose := range [...]DatabaseCurrentBindingPurpose{DatabaseCurrentBindingValues, DatabaseCurrentBindingMetadata} {
		p, _ := databaseCurrentBindingProfileFor(purpose)
		suffix, ok := strings.CutPrefix(name, p.prefix)
		if _, err := hex.DecodeString(suffix); ok && len(suffix) == 32 && err == nil && suffix == strings.ToLower(suffix) {
			return p, true
		}
	}
	return databaseCurrentBindingProfile{}, false
}

// DatabaseCurrentBindingLogin is opened in the role owner's Pod. The
// caller must independently authorize every target before invoking Login.
type DatabaseCurrentBindingLogin struct {
	Projection DatabaseOfferReadConfig
	Purpose    DatabaseCurrentBindingPurpose
	ActorUID   string
}

func (c DatabaseCurrentBindingLogin) Login(ctx context.Context, target DatabaseCurrentBindingTarget,
	until time.Time,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	if c.Projection.OpenBaoOrigin != platformLoginOrigin {
		return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrInvalid
	}
	return c.login(ctx, target, until)
}

func (c DatabaseCurrentBindingLogin) login(ctx context.Context, target DatabaseCurrentBindingTarget,
	until time.Time,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	p, path, _, err := target.role(c.Purpose)
	if err != nil || ctx == nil || ctx.Err() != nil || !time.Now().Before(until) || !jwsv1.ValidJTI(c.ActorUID) ||
		target.ServerSPKI == ([sha256.Size]byte{}) || c.Projection.OpenBaoOrigin != target.Vault.Origin ||
		!databaseOfferMaterialPaths(c.Projection.OpenBaoCAFile, c.Projection.KubernetesTokenFile, c.Projection.OfferTokenFile) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(until, time.Now().Add(databaseOfferReaderTTL)))
	defer cancel()
	jwt, uid, expiry, err := c.Projection.projectedReaderFor(ctx, p.audience, p.identity)
	if err != nil || uid != c.ActorUID {
		return none, dborderowner.ErrDenied
	}
	ctx, expire := context.WithDeadline(ctx, expiry)
	defer expire()
	ca, err := readProjected(c.Projection.OpenBaoCAFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(c.Projection.OpenBaoOrigin, ca)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(target.ServerSPKI)
	login, namespace := databaseEnrollmentAuthPrefix+"/login", target.Vault.Namespace
	if c.Purpose == DatabaseCurrentBindingAudit {
		login, namespace = "auth/"+FoundationAuthMount+"/login", ""
	}
	var token string
	var nativeExpiry time.Time
	if c.Purpose == DatabaseCurrentBindingAudit {
		token, nativeExpiry, err = bao.loginDatabaseCurrentAudit(ctx, login, jwt, uid, p)
	} else {
		token, nativeExpiry, err = bao.loginDatabaseInitialBindingService(ctx, jwt, uid, p.identity, p.uses)
	}
	until = earlierDatabaseEnrollmentDeadline(expiry, nativeExpiry)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Path: path, Namespace: namespace, ExpiresAt: until.UTC()}, nil
}

func (b baoClient) loginDatabaseCurrentAudit(ctx context.Context, path, jwt, uid string, profile databaseCurrentBindingProfile) (string, time.Time, error) {
	body, err := json.Marshal(map[string]string{"role": profile.identity.Name, "jwt": jwt})
	if err != nil {
		return "", time.Time{}, dborderowner.ErrUnavailable
	}
	defer clear(body)
	var raw json.RawMessage
	defer func() { clear(raw) }()
	started := time.Now()
	if err := b.call(ctx, http.MethodPost, path, "", body, &raw); err != nil {
		return "", time.Time{}, dborderowner.ErrUnavailable
	}
	token, ttl, ok := decodeDatabaseProbeServiceLogin(raw, profile.identity, uid, profile.uses, databaseOfferReaderTTL)
	if !ok {
		return "", time.Time{}, dborderowner.ErrDenied
	}
	return token, started.Add(ttl), nil
}

// HashDatabaseCurrentBinding calls the pinned root audit hash device with
// three inputs already held by the current binding verifier.
func HashDatabaseCurrentBinding(ctx context.Context, origin, caFile string, server [sha256.Size]byte,
	credential dbordereffect.OpenBaoBindingNativeRequestCredential, input dbordereffect.OpenBaoCurrentHashInput,
) (dbordereffect.OpenBaoCurrentHashes, error) {
	if origin != platformLoginOrigin {
		return dbordereffect.OpenBaoCurrentHashes{}, dborderowner.ErrDenied
	}
	return hashDatabaseCurrentBinding(ctx, origin, caFile, server, credential, input)
}

func hashDatabaseCurrentBinding(ctx context.Context, origin, caFile string, server [sha256.Size]byte,
	credential dbordereffect.OpenBaoBindingNativeRequestCredential, input dbordereffect.OpenBaoCurrentHashInput,
) (dbordereffect.OpenBaoCurrentHashes, error) {
	var none dbordereffect.OpenBaoCurrentHashes
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || input.Query.Read.Source.Vault.Origin != origin ||
		input.Query.Read.Source.DeviceID != databaseBindingAuditDevice || credential.Namespace != "" || credential.Path != databaseBindingAuditHashPath ||
		server == ([sha256.Size]byte{}) || !started.Before(credential.ExpiresAt) || credential.ExpiresAt.After(started.Add(databaseOfferReaderTTL)) ||
		len(credential.Token) > 16<<10 || !databaseDataProbeToken.MatchString(credential.Token) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancel()
	ca, err := readProjected(caFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(origin, ca)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(server)
	var hashes [3]string
	for i, value := range [...]string{input.CreatedTime, input.CA, input.DSN} {
		if value == "" {
			return none, dborderowner.ErrDenied
		}
		body, err := json.Marshal(map[string]string{"input": value})
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		var reply struct {
			Data struct{ Hash string } `json:"data"`
		}
		err = bao.call(ctx, http.MethodPost, credential.Path, credential.Token, body, &reply)
		clear(body)
		digest, valid := strings.CutPrefix(reply.Data.Hash, "hmac-sha256:")
		if _, decodeErr := hex.DecodeString(digest); err != nil || !valid || len(digest) != 64 || decodeErr != nil || digest != strings.ToLower(digest) {
			return none, dborderowner.ErrUnavailable
		}
		hashes[i] = reply.Data.Hash
	}
	if checkDatabaseEnrollmentDeadline(ctx, credential.ExpiresAt) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoCurrentHashes{Query: input.Query, CreatedTimeHash: hashes[0], CAHash: hashes[1], DSNHash: hashes[2],
		MeasuredAt: time.Now().UTC(), ExpiresAt: credential.ExpiresAt}, nil
}
