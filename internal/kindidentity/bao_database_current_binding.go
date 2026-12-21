// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	databaseCurrentValuesRolePrefix = "iori-db-current-values-"
	databaseCurrentMetaRolePrefix   = "iori-db-current-meta-"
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
		return databaseCurrentBindingProfile{identity: FoundationAuditor()}, true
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
		return p, "", "", nil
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

// DatabaseCurrentBindingValuesRole identifies the exact role for the
// single permitted GET of an enrolled initial binding.
func DatabaseCurrentBindingValuesRole(target DatabaseCurrentBindingTarget) (string, error) {
	profile, _, _, err := target.role(DatabaseCurrentBindingValues)
	return profile.identity.Name, err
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

// DatabaseCurrentBindingProjection carries only the token for one OpenBao
// role. Its ServiceAccount UID must match both the controller's verified
// grant and the identity returned by Kubernetes Auth.
type DatabaseCurrentBindingProjection struct {
	OpenBaoOrigin     string
	OpenBaoCAFile     string
	AudienceTokenFile string
	PodName           string
	PodUID            string
}

// DatabaseCurrentBindingLogin is opened in the role owner's Pod. The
// caller must independently authorize every target before invoking Login.
type DatabaseCurrentBindingLogin struct {
	Projection DatabaseCurrentBindingProjection
	Purpose    DatabaseCurrentBindingPurpose
	ActorUID   string
}

func (c DatabaseCurrentBindingLogin) projectedRoleToken(ctx context.Context, profile databaseCurrentBindingProfile) (string, time.Time, error) {
	cfg := c.Projection
	jwt, claims, err := readDatabaseRoleToken(cfg.AudienceTokenFile, profile.audience, profile.identity, cfg.PodName, cfg.PodUID)
	if err != nil || claims.accountUID != c.ActorUID {
		return "", time.Time{}, dborderowner.ErrDenied
	}
	until, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return "", time.Time{}, dborderowner.ErrUnavailable
	}
	return jwt, earlierDatabaseEnrollmentDeadline(until, time.Unix(claims.expiresAt, 0)), nil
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
	if err != nil || c.Purpose == DatabaseCurrentBindingAudit || ctx == nil || ctx.Err() != nil || !time.Now().Before(until) || !jwsv1.ValidJTI(c.ActorUID) ||
		target.ServerSPKI == ([sha256.Size]byte{}) || c.Projection.OpenBaoOrigin != target.Vault.Origin ||
		!databaseOfferMaterialPaths(c.Projection.OpenBaoCAFile, c.Projection.AudienceTokenFile) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(until, time.Now().Add(databaseOfferReaderTTL)))
	defer cancel()
	jwt, expiry, err := c.projectedRoleToken(ctx, p)
	if err != nil {
		return none, err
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
	token, nativeExpiry, err := bao.loginDatabaseInitialBindingService(ctx, jwt, c.ActorUID, p.identity, p.uses)
	until = earlierDatabaseEnrollmentDeadline(expiry, nativeExpiry)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Path: path, Namespace: target.Vault.Namespace, ExpiresAt: until.UTC()}, nil
}
