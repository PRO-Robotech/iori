// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	DatabaseEnrollmentObserverAudience = "iori://kind/iori-database-enrollment-reader"
	databaseEnrollmentObserverPrefix   = "iori-db-observe-"
)

var databaseEnrollmentObserverName = regexp.MustCompile("^" + databaseEnrollmentObserverPrefix + "[0-9a-f]{32}$")

func databaseEnrollmentObserverParameters(name string) map[string]string {
	parameters := databaseEnrollmentKubernetesParameters(name, DatabaseEnrollmentObserverAudience)
	actor := databaseOfferReaderIdentity()
	parameters["bound_service_account_names"] = actor.ServiceAccount
	parameters["bound_service_account_namespaces"] = actor.Namespace
	parameters["token_ttl"] = databaseOfferReaderTTL.String()
	parameters["token_max_ttl"] = databaseOfferReaderTTL.String()
	return parameters
}

// Only the assignment controller can check a report. Its policy reads the
// registration records for one generation and its own two authorization
// records. No listing, token minting, KV data, private keys or write APIs.
func planDatabaseEnrollmentObserver(scope dborderowner.Scope, generation string) (DatabaseEnrollmentKubernetesRole, error) {
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, err
	}
	key := sha256.Sum256([]byte(names.Namespace + "\x00" + names.Provisioner))
	name := databaseEnrollmentObserverPrefix + hex.EncodeToString(key[:16])
	child := strings.TrimPrefix(names.Namespace, dbordereffect.DatabaseEnrollmentParentNamespace+"/")
	base := child + "/"
	paths := map[string]databaseEnrollmentACL{
		"sys/namespaces/" + child:                       databaseEnrollmentRead("sudo"),
		base + "sys/auth":                               databaseEnrollmentRead("sudo"),
		base + "sys/mounts":                             databaseEnrollmentRead("sudo"),
		base + databasePrimaryMount + "/config":         databaseEnrollmentRead(),
		base + databaseBindingMount + "/config":         databaseEnrollmentRead(),
		"sys/policies/acl/" + name:                      databaseEnrollmentRead(),
		"auth/" + FoundationAuthMount + "/role/" + name: databaseEnrollmentRead(),
	}
	for _, role := range names.RoleNames() {
		paths[base+"auth/"+databaseCertMount+"/certs/"+role] = databaseEnrollmentRead()
		paths[base+"sys/policies/acl/"+role] = databaseEnrollmentRead()
		paths[base+"identity/entity/name/"+role] = databaseEnrollmentRead()
	}
	return newDatabaseEnrollmentObserverRole(name, paths)
}

func newDatabaseEnrollmentObserverRole(name string, paths map[string]databaseEnrollmentACL) (DatabaseEnrollmentKubernetesRole, error) {
	reader, err := newDatabaseEnrollmentKubernetesRole(name, paths)
	if err != nil {
		return DatabaseEnrollmentKubernetesRole{}, err
	}
	reader.Audience = DatabaseEnrollmentObserverAudience
	reader.RoleBody, err = json.Marshal(databaseEnrollmentObserverParameters(name))
	return reader, err
}

func matchesDatabaseEnrollmentObserver(data map[string]any, reader DatabaseEnrollmentKubernetesRole) bool {
	actor := databaseOfferReaderIdentity()
	actor.Name = reader.Name
	expected := baoAuditRole{role: actor, audience: DatabaseEnrollmentObserverAudience, ttl: databaseOfferReaderTTLSeconds}
	return reader.Audience == expected.audience && databaseEnrollmentObserverName.MatchString(reader.Name) && len(expected.differentFields(data)) == 0
}

// DatabaseEnrollmentObserverLogin reopens projected files on every observation.
// The API token and reader token must identify the same current controller Pod.
type DatabaseEnrollmentObserverLogin struct {
	OpenBaoOrigin, OpenBaoCAFile         string
	KubernetesTokenFile, ReaderTokenFile string
	PodName, PodUID                      string
	ServerSPKISHA256                     [sha256.Size]byte
}

func (cfg DatabaseEnrollmentObserverLogin) ReadCredential(ctx context.Context, scope dborderowner.Scope, generation string) (dbordereffect.OpenBaoDatabaseEnrollmentReadCredential, error) {
	if cfg.OpenBaoOrigin != platformLoginOrigin {
		return dbordereffect.OpenBaoDatabaseEnrollmentReadCredential{}, dborderowner.ErrInvalid
	}
	return cfg.readCredential(ctx, scope, generation)
}

func (cfg DatabaseEnrollmentObserverLogin) readCredential(ctx context.Context, scope dborderowner.Scope, generation string) (dbordereffect.OpenBaoDatabaseEnrollmentReadCredential, error) {
	var none dbordereffect.OpenBaoDatabaseEnrollmentReadCredential
	role, err := planDatabaseEnrollmentObserver(scope, generation)
	if err != nil {
		return none, err
	}
	if ctx == nil {
		return none, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, databaseOfferReaderTTL)
	defer cancel()
	bao, token, until, err := cfg.open(ctx, role)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	return dbordereffect.OpenBaoDatabaseEnrollmentReadCredential{
		Scope: scope, Generation: generation, Namespace: dbordereffect.DatabaseEnrollmentParentNamespace, Token: token, ExpiresAt: until.UTC(),
	}, nil
}

// ReadKubernetesEnrollment independently observes a V2 enrollment using the
// assignment controller's Kubernetes-auth role. Callers bracket this read
// with current assignment and SQL/WAL confirmations for the same scope.
func (cfg DatabaseEnrollmentObserverLogin) ReadKubernetesEnrollment(ctx context.Context, scope dborderowner.Scope, generation string) (BaoDatabaseEnrollmentVerifiedReadback, error) {
	if cfg.OpenBaoOrigin != platformLoginOrigin {
		return BaoDatabaseEnrollmentVerifiedReadback{}, dborderowner.ErrInvalid
	}
	return cfg.readKubernetesEnrollment(ctx, scope, generation)
}

func (cfg DatabaseEnrollmentObserverLogin) readKubernetesEnrollment(ctx context.Context, scope dborderowner.Scope, generation string) (BaoDatabaseEnrollmentVerifiedReadback, error) {
	var none BaoDatabaseEnrollmentVerifiedReadback
	plan, err := planDatabaseKubernetesEnrollment(scope, generation)
	if err != nil {
		return none, err
	}
	if ctx == nil {
		return none, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	bao, token, expiry, err := cfg.open(ctx, plan.roles[databaseKubernetesObserver])
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	deadline, _ := ctx.Deadline()
	until := earlierDatabaseEnrollmentDeadline(deadline, expiry)
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	receipt, err := bao.readDatabaseKubernetesEnrollment(ctx, token, plan)
	if err != nil {
		return none, err
	}
	if checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return BaoDatabaseEnrollmentVerifiedReadback{
		Receipt: receipt, OpenBaoServerSPKISHA256: cfg.ServerSPKISHA256, ValidUntil: until.UTC(),
	}, nil
}

func (cfg DatabaseEnrollmentObserverLogin) open(ctx context.Context, role DatabaseEnrollmentKubernetesRole) (baoClient, string, time.Time, error) {
	var none baoClient
	if ctx.Err() != nil || cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!databaseOfferMaterialPaths(cfg.OpenBaoCAFile, cfg.KubernetesTokenFile, cfg.ReaderTokenFile) {
		return none, "", time.Time{}, dborderowner.ErrInvalid
	}
	pod := DatabaseOfferReadConfig{PodName: cfg.PodName, PodUID: cfg.PodUID, KubernetesTokenFile: cfg.KubernetesTokenFile, OfferTokenFile: cfg.ReaderTokenFile}
	jwt, uid, until, err := pod.projectedReader(ctx, role.Audience)
	if err != nil {
		return none, "", time.Time{}, err
	}
	ca, err := readProjected(cfg.OpenBaoCAFile)
	if err != nil {
		return none, "", time.Time{}, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, ca)
	if err != nil {
		return none, "", time.Time{}, err
	}
	ready := false
	defer func() {
		if !ready {
			bao.http.CloseIdleConnections()
		}
	}()
	bao.pinDatabaseEnrollmentServer(cfg.ServerSPKISHA256)
	actor := databaseOfferReaderIdentity()
	actor.Name = role.Name
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	token, expiry, err := bao.loginDatabaseControllerReader(ctx, jwt, uid, actor)
	if err != nil {
		return none, "", time.Time{}, dborderowner.ErrUnavailable
	}
	until = earlierDatabaseEnrollmentDeadline(until, expiry)
	ctx, done := context.WithDeadline(ctx, until)
	defer done()
	if err := bao.checkDatabaseEnrollmentPolicy(ctx, token, role); err != nil {
		return none, "", time.Time{}, dborderowner.ErrDenied
	}
	record, err := bao.readDatabaseEnrollmentRecord(ctx, token, role.RolePath)
	if err != nil || !matchesDatabaseEnrollmentObserver(record, role) {
		return none, "", time.Time{}, dborderowner.ErrDenied
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return none, "", time.Time{}, dborderowner.ErrUnavailable
	}
	ready = true
	return bao, token, until, nil
}
