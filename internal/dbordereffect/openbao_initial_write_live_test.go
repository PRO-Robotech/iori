// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/testopenbao"
)

func TestOpenBaoInitialWriteWithShortLiveEnrollment(t *testing.T) {
	cfg, order := brokerClockFixture()
	generation := brokerTestUID(71)
	names, err := DatabaseEnrollmentNames(cfg.Scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := cfg.ExpectedBinding(order.Key)
	if err != nil {
		t.Fatal(err)
	}
	role, err := names.OrderName(binding.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	fixture := testopenbao.OpenScopedBindingIssuer(t, cfg.Vault.KVMount, binding.Reference.Path, OpenBaoEffectRequestHeader,
		names.Namespace, generation, role)
	cfg.Vault, cfg.RootCAs, cfg.ServerSPKISHA256 = fixture.Endpoint, fixture.Roots(), fixture.ServerSPKISHA256
	cfg.AuditClock = OpenBaoAuditClockPolicy{Source: OpenBaoAuditSource{Vault: cfg.Vault,
		NamespaceID: fixture.NamespaceID, MountAccessor: fixture.MountAccessor, DeviceID: fixture.AuditDevice, DeviceEpoch: brokerTestUID(72)},
		AuditClockUncertainty: time.Second}
	cfg.Timeout = 3 * time.Second
	cfg.SignPermit = initialWriteTestPermit
	var leaseReads int
	reader := initialWriteTestEnrollment(t, cfg, generation, func(lease *OpenBaoBindingEnrollmentLease) {
		leaseReads++
		if !fixture.ConfirmScope(generation) {
			t.Fatal("live OpenBao generation, mount or one-use role did not match")
		}
	})
	native := initialWriteTestIssuerConfig(cfg, generation)
	native.AuditDevicePath = fixture.AuditDevice
	native.AuditEpochHMAC = fixture.AuditHash(OpenBaoBindingAuditEpochInput(cfg.AuditClock.Source))
	credentials := func(from testopenbao.BindingRouteCredential, namespace string) OpenBaoBindingNativeCredentialSource {
		return func(context.Context, OpenBaoBindingNativeEnrollment) (OpenBaoBindingNativeRequestCredential, error) {
			return OpenBaoBindingNativeRequestCredential{Token: from.Token, Namespace: namespace, Path: from.Path, ExpiresAt: from.ExpiresAt}, nil
		}
	}
	native.CreateCredential = credentials(fixture.Create, cfg.Vault.Namespace)
	native.LookupCredential = credentials(fixture.Lookup, cfg.Vault.Namespace)
	native.AuditCredential = credentials(fixture.Audit, "")
	native.VerifyEnrollment = func(ctx context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingNativeEnrollment, error) {
		lease, err := reader.readLease(ctx, query)
		return OpenBaoBindingNativeEnrollment{Query: lease.Query, Role: lease.Role, Policy: lease.Policy, ValidUntil: lease.ValidUntil,
			Enrollment: openBaoScopedEnrollment(cfg.AuditClock.Source, lease.Generation)}, err
	}
	attest := func(_ context.Context, source OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
		if fixture.AuditHash(OpenBaoBindingAuditEpochInput(source)) != native.AuditEpochHMAC {
			return OpenBaoCurrentSource{}, dborderowner.ErrUnavailable
		}
		return initialWriteTestAudit(cfg, source, generation), nil
	}
	if err := BindOpenBaoInitialWrite(&cfg, &native, reader, attest, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	issuer, err := NewOpenBaoBindingNativeIssuer(native)
	if err != nil {
		t.Fatal(err)
	}
	var credential OpenBaoBindingCredential
	var issuance OpenBaoBindingIssuance
	cfg.IssueCredential = func(ctx context.Context, claim OpenBaoBindingClaim, _ SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
		var err error
		credential, issuance, err = issuer.Issue(ctx, claim)
		return credential, err
	}
	var consumedAt time.Time
	broker := brokerFixture(t, cfg, order, func(ctx context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
		if !consumedAt.IsZero() || leaseReads != 2 || ctx.Err() != nil {
			t.Fatal("binding did not reach the WAL boundary with a renewed generation lease")
		}
		dispatch := brokerTestDispatch(permit, request, proof)
		consumedAt = dispatch.ConsumedAt
		return dispatch, nil
	})
	receipt, err := broker.Write(t.Context(), order, brokerTestValues)
	if err != nil || leaseReads != 3 || receipt.Version != "1" || receipt.BrokerRequestID != issuance.Query.Claim.Request.RequestID {
		t.Fatalf("real OpenBao did not apply the exact guarded binding: %v (generation reads: %d)", err, leaseReads)
	}
	requested := fixture.ConfirmWrite(receipt.VaultRequestID, credential.Token, receipt.BrokerRequestID, issuance.AccessorHash, issuance.CorrelationHash,
		map[string]string{"ca": brokerTestValues.CA, "dsn": brokerTestValues.DSN})
	if requested.Add(-time.Second).Before(consumedAt) || !requested.Add(time.Second).Before(credential.ExpiresAt) {
		t.Fatal("native audit request fell outside the WAL and token validity interval")
	}
}
