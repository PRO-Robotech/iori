// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoBindingNativeIssuerLive(t *testing.T) {
	const mount = "fixture-bindings"
	const prefix = mount + "/data/fixture-account/fixture-environment"
	sourceID := "db-" + strings.Repeat("a", 64)
	path := prefix + "/" + sourceID
	fixture := testopenbao.OpenBindingIssuer(t, mount, path, dbordereffect.OpenBaoEffectRequestHeader)
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "initial"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	claim := dbordereffect.OpenBaoBindingClaim{
		Target: dbordereffect.OpenBaoBindingTarget{Vault: fixture.Endpoint, Binding: dborderowner.Binding{
			SourceID: sourceID, LogicalVersion: "initial", Reference: workloaddelivery.Reference{Path: path, Version: "1"},
		}},
		Request: dborderowner.EffectRequest{Intent: dborderowner.EffectIntent{Order: order, Operation: dborderowner.CreateBinding}, RequestID: uuid.NewString()},
	}
	audit := dbordereffect.OpenBaoAuditSource{Vault: fixture.Endpoint, DeviceID: fixture.AuditDevice,
		DeviceEpoch: uuid.NewString(), NamespaceID: "root", MountAccessor: fixture.MountAccessor}
	enrolledQuery := dbordereffect.OpenBaoBindingIssuanceQuery{Claim: claim, Source: audit}
	asSource := func(credential testopenbao.BindingRouteCredential) dbordereffect.OpenBaoBindingNativeCredentialSource {
		return func(_ context.Context, enrollment dbordereffect.OpenBaoBindingNativeEnrollment) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			if enrollment.Query != enrolledQuery || enrollment.Role != fixture.Role || enrollment.Policy != fixture.Policy {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: credential.Token, Path: credential.Path,
				ExpiresAt: credential.ExpiresAt}, nil
		}
	}
	cfg := dbordereffect.OpenBaoBindingNativeIssuerConfig{
		Scope: scope, Audit: audit, VaultPathPrefix: prefix, AuditDevicePath: fixture.AuditDevice,
		RootCAs: fixture.Roots(), ServerSPKISHA256: fixture.ServerSPKISHA256, Timeout: 3 * time.Second,
		TokenTTL: 15 * time.Second, ClockUncertainty: time.Second,
		AuditEpochHMAC: fixture.AuditHash(dbordereffect.OpenBaoBindingAuditEpochInput(audit)),
		VerifyEnrollment: func(_ context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingNativeEnrollment, error) {
			if query != enrolledQuery {
				return dbordereffect.OpenBaoBindingNativeEnrollment{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoBindingNativeEnrollment{Query: enrolledQuery, Role: fixture.Role, Policy: fixture.Policy,
				ValidUntil: time.Now().Add(25 * time.Second)}, nil
		},
		CreateCredential: asSource(fixture.Create), LookupCredential: asSource(fixture.Lookup), AuditCredential: asSource(fixture.Audit),
	}
	issuer, err := dbordereffect.NewOpenBaoBindingNativeIssuer(cfg)
	if err != nil {
		t.Fatal("native issuer rejected the pinned disposable enrollment")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	foreign := claim
	foreign.Target.Binding.Reference.Path += "-adjacent"
	if credential, evidence, err := issuer.Issue(ctx, foreign); credential != (dbordereffect.OpenBaoBindingCredential{}) ||
		evidence != (dbordereffect.OpenBaoBindingIssuance{}) || !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("native issuer accepted a different literal KV path")
	}
	credential, issuance, err := issuer.Issue(ctx, claim)
	if err != nil || credential.Token == "" || credential.Claim != claim || issuance.Query != enrolledQuery ||
		!issuance.IssuedAt.Before(issuance.ExpiresAt) || issuance.ExpiresAt != credential.ExpiresAt ||
		issuance.ExpiresAt.After(issuance.IssuedAt.Add(cfg.TokenTTL)) ||
		issuance.AccessorHash == issuance.CorrelationHash || issuance.CorrelationHash != fixture.AuditHash(claim.Request.RequestID) {
		t.Fatal("native issuer did not return the exact bound one-use credential and audit evidence")
	}

	values := map[string]string{"ca": "synthetic-public-ca-contents", "dsn": "synthetic-database-connection"}
	fixture.CheckSingleWrite(credential.Token, claim.Request.RequestID, issuance.AccessorHash, issuance.CorrelationHash, values)
}
