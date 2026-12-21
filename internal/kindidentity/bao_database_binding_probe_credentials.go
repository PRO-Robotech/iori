// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// BaoDatabaseBindingCredentials gives the infrastructure controller readback
// and issuance credentials for one pinned native metadata enrollment.
type BaoDatabaseBindingCredentials struct {
	plan  databaseBindingProbePlan
	probe *databaseProbeLogin
}

func NewBaoDatabaseBindingCredentials(cfg BaoDatabaseDataProbeCredentialsConfig, pin dborderowner.OpenBaoBindingFenceRequest) (*BaoDatabaseBindingCredentials, error) {
	plan, err := planDatabaseBindingProbes(cfg.Scope, cfg.Vault, cfg.VaultPathPrefix, cfg.ServerSPKISHA256, pin)
	if err != nil {
		return nil, err
	}
	probe, err := newDatabaseProbeLogin(cfg, databaseBindingProbeAuth())
	if err != nil {
		return nil, err
	}
	return &BaoDatabaseBindingCredentials{plan: plan, probe: probe}, nil
}

func (c *BaoDatabaseBindingCredentials) Close() {
	if c != nil && c.probe != nil {
		c.probe.http.CloseIdleConnections()
	}
}

// ReadCredential supplies the independent one-use readback credentials.
func (c *BaoDatabaseBindingCredentials) ReadCredential(ctx context.Context, entry dborderowner.OpenBaoBindingIssuerEnrollment, path string) (
	dborderowner.OpenBaoBindingEnrollmentCredential, error,
) {
	if !c.matches(ctx, entry) {
		return dborderowner.OpenBaoBindingEnrollmentCredential{}, dborderowner.ErrUnavailable
	}
	for _, route := range c.plan.readRoutes() {
		if route.path == path {
			return c.probe.login(ctx, c.plan.probeRoleName(databaseBindingReadRolePrefix, route), route, 1)
		}
	}
	return dborderowner.OpenBaoBindingEnrollmentCredential{}, dborderowner.ErrUnavailable
}

// Credential supplies a short session that can only mint one-use subkeys
// credentials with the exact role and policy named by this enrollment.
func (c *BaoDatabaseBindingCredentials) Credential(ctx context.Context, entry dborderowner.OpenBaoBindingIssuerEnrollment) (
	dborderowner.OpenBaoBindingIssuerCredential, error,
) {
	var none dborderowner.OpenBaoBindingIssuerCredential
	if !c.matches(ctx, entry) {
		return none, dborderowner.ErrUnavailable
	}
	route := c.plan.issue
	credential, err := c.probe.login(ctx, c.plan.probeRoleName(databaseBindingIssueRolePrefix, route), route, 0)
	if err != nil {
		return none, err
	}
	return dborderowner.OpenBaoBindingIssuerCredential{Vault: credential.Vault, Path: credential.Path, Token: credential.Token, ExpiresAt: credential.ExpiresAt}, nil
}

func (c *BaoDatabaseBindingCredentials) matches(ctx context.Context, entry dborderowner.OpenBaoBindingIssuerEnrollment) bool {
	return c != nil && c.probe != nil && ctx != nil && ctx.Err() == nil && entry == c.plan.pin.Enrollment.Enrollment
}
