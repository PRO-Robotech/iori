// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoDatabaseEnrollmentProviderLive(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	generation := uuid.NewString()
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	epoch := uuid.NewString()
	fixture := openDatabaseEnrollment(t, databaseEnrollmentConfig{Namespace: names.Namespace,
		Provisioner: names.Provisioner, OrderPrefix: names.OrderPrefix, AuthMount: "iori-d5-cert", KVMount: "fixture-bindings",
		AuditInput: dbordereffect.OpenBaoBindingAuditEpochInput(dbordereffect.OpenBaoAuditSource{DeviceEpoch: epoch})})
	audit := dbordereffect.OpenBaoAuditSource{Vault: fixture.Endpoint, DeviceID: fixture.AuditDevice, DeviceEpoch: epoch,
		NamespaceID: fixture.NamespaceID, MountAccessor: fixture.MountAccessor}
	prefix := fixture.Endpoint.KVMount + "/data/account/environment"
	broker := dbordereffect.OpenBaoBrokerConfig{Scope: scope, Vault: fixture.Endpoint, VaultPathPrefix: prefix, RootCAs: fixture.Roots(),
		ServerSPKISHA256: fixture.ServerSPKI, Timeout: 3 * time.Second,
		AuditClock: dbordereffect.OpenBaoAuditClockPolicy{Source: audit, MaxSendToAudit: time.Millisecond},
		AttestAuditClock: func(_ context.Context, query dbordereffect.OpenBaoAuditClockQuery) (dbordereffect.OpenBaoAuditClockProof, error) {
			now := time.Now()
			return dbordereffect.OpenBaoAuditClockProof{Query: query, MeasuredAt: now, ExpiresAt: now.Add(time.Second)}, nil
		}}
	issuer := dbordereffect.OpenBaoBindingNativeIssuerConfig{Scope: scope, Audit: audit, VaultPathPrefix: prefix,
		AuditDevicePath: fixture.AuditDevice, AuditEpochHMAC: fixture.AuditHMAC, ServerSPKISHA256: fixture.ServerSPKI}
	enrollment := dbordereffect.OpenBaoBindingEnrollmentReaderConfig{Scope: scope, Audit: audit, VaultPathPrefix: prefix,
		Generation: generation, ServerSPKISHA256: fixture.ServerSPKI}
	var requests []string
	accessor := fixture.ProvisionerAccessor
	config := dbordereffect.OpenBaoProviderProbeAuthorities{
		Credential: func(_ context.Context, _ dbordereffect.OpenBaoProviderEnrollmentQuery, path, namespace string) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			requests = append(requests, path)
			cred, ok := fixture.Credentials[path]
			if !ok {
				t.Errorf("provider probe requested undeclared control route %q", path)
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: cred.Token, Path: cred.Path, Namespace: namespace, ExpiresAt: cred.ExpiresAt}, nil
		},
		DatabaseEnrollment: &dbordereffect.OpenBaoDatabaseEnrollmentConfig{CertificateSPKISHA256: fixture.CertificateSPKI, AuthMountAccessor: fixture.AuthMountAccessor, EntityID: fixture.EntityID,
			ProvisionerAccessor: func(_ context.Context, query dbordereffect.OpenBaoProviderEnrollmentQuery) (string, error) {
				if query.Scope != scope || query.Generation != generation || query.Audit != audit || query.VaultPathPrefix != prefix {
					return "", dborderowner.ErrDenied
				}
				return accessor, nil
			},
		},
	}
	probe, err := dbordereffect.NewOpenBaoProviderProbe(broker, issuer, enrollment, config)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := probe.Confirm(t.Context()); err != nil || !time.Now().Before(until) || len(requests) != 6 {
		t.Fatalf("live installed authority not confirmed: %v, %v, routes %v", until, err, requests)
	}
	for _, change := range []func(*dbordereffect.OpenBaoDatabaseEnrollmentConfig){
		func(profile *dbordereffect.OpenBaoDatabaseEnrollmentConfig) {
			profile.AuthMountAccessor = "auth_cert_foreign"
		},
		func(profile *dbordereffect.OpenBaoDatabaseEnrollmentConfig) { profile.CertificateSPKISHA256[0] ^= 1 },
		func(profile *dbordereffect.OpenBaoDatabaseEnrollmentConfig) { profile.EntityID = "unrelated-entity" },
	} {
		foreign := *config.DatabaseEnrollment
		change(&foreign)
		foreignAuthorities := config
		foreignAuthorities.DatabaseEnrollment = &foreign
		foreignProbe, err := dbordereffect.NewOpenBaoProviderProbe(broker, issuer, enrollment, foreignAuthorities)
		if err != nil {
			t.Fatal(err)
		}
		if until, err := foreignProbe.Confirm(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() {
			t.Fatalf("foreign installer enrollment was accepted: %v, %v", until, err)
		}
	}
	accessor = uuid.NewString()
	if until, err := probe.Confirm(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() {
		t.Fatalf("unrecognized accessor accepted: %v, %v", until, err)
	}
	accessor = fixture.ProvisionerAccessor
	fixture.RevokeProvisioner()
	if until, err := probe.Confirm(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() {
		t.Fatalf("revoked installer accepted: %v, %v", until, err)
	}
	fixture.ChangeEnrollmentPolicy()
	requests = nil
	if until, err := probe.Confirm(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() || len(requests) != 3 {
		t.Fatalf("foreign policy accepted: %v, %v, routes %v", until, err, requests)
	}
	broker.Vault.Namespace = ""
	broker.AuditClock.Source.Vault = broker.Vault
	broker.AuditClock.Source.NamespaceID = "root"
	issuer.Audit, enrollment.Audit = broker.AuditClock.Source, broker.AuditClock.Source
	if _, err := dbordereffect.NewOpenBaoProviderProbe(broker, issuer, enrollment, config); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("native per-Environment policy collector accepted shared root: %v", err)
	}
}
