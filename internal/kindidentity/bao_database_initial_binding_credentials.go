// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type BaoDatabaseInitialBindingCredentialsConfig struct {
	Login           DatabaseEnrollmentObserverLogin
	VaultPathPrefix string
	Confirm         DatabaseInitialBindingConfirmationSource
}

// BaoDatabaseInitialBindingCredentials confines the enrolled controller Pod
// to the native readback, mint and accessor lookup routes of one order.
type BaoDatabaseInitialBindingCredentials struct {
	cfg  BaoDatabaseInitialBindingCredentialsConfig
	plan databaseInitialBindingPlan
}

func NewBaoDatabaseInitialBindingCredentials(cfg BaoDatabaseInitialBindingCredentialsConfig,
	entry DatabaseInitialBindingEnrollment,
) (*BaoDatabaseInitialBindingCredentials, error) {
	if cfg.Login.OpenBaoOrigin != platformLoginOrigin {
		return nil, dborderowner.ErrInvalid
	}
	return newBaoDatabaseInitialBindingCredentials(cfg, entry)
}

func newBaoDatabaseInitialBindingCredentials(cfg BaoDatabaseInitialBindingCredentialsConfig,
	entry DatabaseInitialBindingEnrollment,
) (*BaoDatabaseInitialBindingCredentials, error) {
	if cfg.Confirm == nil || cfg.Login.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		!databaseOfferMaterialPaths(cfg.Login.OpenBaoCAFile, cfg.Login.KubernetesTokenFile, cfg.Login.ReaderTokenFile) {
		return nil, dborderowner.ErrInvalid
	}
	entry.Order.AcceptedAt = entry.Order.AcceptedAt.UTC()
	plan, err := planDatabaseInitialBinding(cfg.Login.OpenBaoOrigin, cfg.VaultPathPrefix, entry)
	if err != nil {
		return nil, err
	}
	return &BaoDatabaseInitialBindingCredentials{cfg: cfg, plan: plan}, nil
}

func (c *BaoDatabaseInitialBindingCredentials) ReadCredential(ctx context.Context, lease dbordereffect.OpenBaoBindingEnrollmentLease,
	path string,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if c == nil || !c.matchesQuery(lease.Query) || lease.Role != c.plan.name || lease.Policy != c.plan.name ||
		lease.Generation != c.plan.enrollment.OpenBao.Generation || lease.ServerSPKISHA256 != c.cfg.Login.ServerSPKISHA256 {
		return none, dborderowner.ErrDenied
	}
	for _, route := range c.plan.reads {
		if path == route.route.path {
			return c.login(ctx, route, lease.ValidUntil, -1)
		}
	}
	return none, dborderowner.ErrDenied
}

func (c *BaoDatabaseInitialBindingCredentials) CreateCredential(ctx context.Context, enrollment dbordereffect.OpenBaoBindingNativeEnrollment) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	if !c.matchesEnrollment(enrollment) {
		return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
	}
	return c.login(ctx, c.plan.issue, enrollment.ValidUntil, 0)
}

func (c *BaoDatabaseInitialBindingCredentials) LookupCredential(ctx context.Context, enrollment dbordereffect.OpenBaoBindingNativeEnrollment) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	if !c.matchesEnrollment(enrollment) {
		return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
	}
	return c.login(ctx, c.plan.lookup, enrollment.ValidUntil, 1)
}

func (c *BaoDatabaseInitialBindingCredentials) matchesEnrollment(native dbordereffect.OpenBaoBindingNativeEnrollment) bool {
	return c != nil && c.matchesQuery(native.Query) && native.Role == c.plan.name && native.Policy == c.plan.name && native.Enrollment == c.plan.enrollment.OpenBao
}

func (c *BaoDatabaseInitialBindingCredentials) matchesQuery(query dbordereffect.OpenBaoBindingIssuanceQuery) bool {
	entry := c.plan.enrollment
	intent := query.Claim.Request.Intent
	return query.Claim.Target.Vault == entry.Vault && query.Claim.Target.Binding == entry.Binding && query.Source.Vault == entry.Vault &&
		query.Source.NamespaceID == entry.OpenBao.NamespaceID && query.Source.MountAccessor == entry.OpenBao.MountAccessor &&
		jwsv1.ValidJTI(query.Claim.Request.RequestID) && intent.Operation == dborderowner.CreateBinding && intent.Order.Key == entry.Order.Key &&
		intent.Order.AttemptID == entry.Order.AttemptID && intent.Order.DecisionID == entry.Order.DecisionID
}

func (c *BaoDatabaseInitialBindingCredentials) login(ctx context.Context, selection databaseInitialBindingRoute, until time.Time, uses int) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(until, time.Now().Add(databaseOfferReaderTTL)))
	defer cancel()
	fact, err := confirmDatabaseInitialBinding(ctx, c.cfg.Confirm, c.plan.enrollment.Order.Key)
	if err != nil || fact.Enrollment != c.plan.enrollment {
		return none, dborderowner.ErrUnavailable
	}
	deadline, _ := ctx.Deadline()
	until = earlierDatabaseEnrollmentDeadline(deadline, fact.Assignment.ValidUntil)
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	login := c.cfg.Login
	pod := DatabaseOfferReadConfig{PodName: login.PodName, PodUID: login.PodUID,
		KubernetesTokenFile: login.KubernetesTokenFile, OfferTokenFile: login.ReaderTokenFile}
	jwt, uid, expires, err := pod.projectedReader(ctx, selection.role.Audience)
	if err != nil {
		return none, err
	}
	ca, err := readProjected(login.OpenBaoCAFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	bao, err := databaseEnrollmentBao(login.OpenBaoOrigin, ca)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	bao.pinDatabaseEnrollmentServer(login.ServerSPKISHA256)
	actor := databaseOfferReaderIdentity()
	actor.Name = selection.role.Name
	ctx, expire := context.WithDeadline(ctx, expires)
	defer expire()
	var token string
	if uses < 0 {
		token, until, err = bao.loginDatabaseControllerReader(ctx, jwt, uid, actor)
	} else {
		token, until, err = bao.loginDatabaseInitialBindingService(ctx, jwt, uid, actor, uses)
	}
	until = earlierDatabaseEnrollmentDeadline(until, expires)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	route := selection.route
	return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Namespace: route.vault.Namespace, Path: route.path, ExpiresAt: until.UTC()}, nil
}

func (b baoClient) loginDatabaseInitialBindingService(ctx context.Context, jwt, uid string, actor FoundationRole, uses int) (string, time.Time, error) {
	return b.loginDatabaseEnrollmentService(ctx, databaseEnrollmentAuthPrefix, jwt, uid, actor, uses)
}

func (b baoClient) loginDatabaseEnrollmentService(ctx context.Context, mount, jwt, uid string, actor FoundationRole, uses int) (string, time.Time, error) {
	body, err := json.Marshal(map[string]string{"role": actor.Name, "jwt": jwt})
	if err != nil {
		return "", time.Time{}, dborderowner.ErrUnavailable
	}
	defer clear(body)
	var raw json.RawMessage
	defer func() { clear(raw) }()
	started := time.Now()
	if err := b.call(ctx, http.MethodPost, mount+"/login", "", body, &raw); err != nil {
		return "", time.Time{}, dborderowner.ErrUnavailable
	}
	token, ttl, ok := decodeDatabaseProbeServiceLogin(raw, actor, uid, uses, databaseOfferReaderTTL)
	if !ok {
		return "", time.Time{}, dborderowner.ErrDenied
	}
	return token, started.Add(ttl), nil
}
