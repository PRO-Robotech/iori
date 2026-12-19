//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func newDirectorySnapshot(t *testing.T) (*databaseDirectorySnapshot, *ioriv1.ControllerTarget, *error) {
	t.Helper()
	f := newDatabaseMetadataProfileFixture(t)
	guard := &nativeWorkloadObservation{
		installation: f.key.InstallationID, cluster: f.selector.ClusterID,
		config:  nativeVaultWorkloadObservation{TargetID: f.key.TargetID},
		profile: protectedObservationProfile{VaultAudience: f.target.LiveWorkloadIdentity.Audience},
	}
	f.target.Current.Spec.Components = []*ioriv1.ComponentSpec{{Kind: "worker", ComponentId: f.selector.ComponentID}}
	f.target.TrustedBuildState = &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: 1,
		RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false)}
	var failure error
	read := guard.installedDatabaseTarget(f.selector.ComponentID, func(_ context.Context, a store.Address) (*ioriv1.ControllerTarget, error) {
		if a != f.key.Address {
			t.Fatal("unexpected address in proxy target lookup")
		}
		return f.target, failure
	})
	return &databaseDirectorySnapshot{scope: databaseMetadataWorkloadScope(f.selector), read: read}, f.target, &failure
}

func TestDatabaseDirectoryConfirmsTheSameFederationBeforeAndAfterSQL(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
	}{
		{"principal", func(v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000002" }},
		{"federated client", func(v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.ClientId = "soc00000000000000002" }},
		{"cluster", func(v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.ClusterId = "other" }},
		{"audience", func(v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.Audience = "urn:other" }},
		{"expired identity", func(v *ioriv1.ControllerTarget) {
			v.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}},
		{"platform", func(v *ioriv1.ControllerTarget) { v.TrustedBuildState.RequiredPlatforms = []string{"linux/arm64"} }},
		{"component", func(v *ioriv1.ControllerTarget) { v.Current.Spec.Components[0].ComponentId = "foreign" }},
		{"account", func(v *ioriv1.ControllerTarget) { v.Target.Address.AccountId = "acc00000000000000002" }},
		{"spec", func(v *ioriv1.ControllerTarget) { v.Current.SpecDigest = foreignDatabaseProfileDigest }},
		{"generation", func(v *ioriv1.ControllerTarget) { v.Target.Generation++ }},
		{"revision", func(v *ioriv1.ControllerTarget) { v.Target.Revision = proto.Int64(2); v.Current.Revision = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, target, _ := newDirectorySnapshot(t)
			until, err := s.confirm(t.Context(), s.scope)
			if err != nil || !until.Equal(target.LiveWorkloadIdentity.ExpiresAt.AsTime()) {
				t.Fatalf("initial target: %v", err)
			}
			if _, err = s.confirm(t.Context(), s.scope); err != nil {
				t.Fatal(err)
			}
			tc.edit(target)
			if _, err = s.confirm(t.Context(), s.scope); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("authority change was accepted: %v", err)
			}
		})
	}
	s, _, fault := newDirectorySnapshot(t)
	foreign := s.scope
	foreign.InstallationID = "different"
	if _, err := s.read(t.Context(), foreign); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("foreign installation: %v", err)
	}
	*fault = errors.New("authority unavailable")
	if _, err := s.confirm(t.Context(), s.scope); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("transport failure: %v", err)
	}
	*fault = vaultgrant.ErrWorkloadTargetWithdrawn
	if _, err := s.confirm(t.Context(), s.scope); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("withdrawal: %v", err)
	}
}

func TestDatabaseDirectoryUsesOnlyThePinnedProxyReader(t *testing.T) {
	issuer := newDatabaseReferenceTestAuthority(t)
	leaf := issuer.credential(t, "iori_proxy", 11, "")
	dsn := fmt.Sprintf("postgresql://iori_vault_workload_guard@iori-postgres-rw.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s&sslkey=%s", leaf.CertificateFile, leaf.KeyFile)
	source := Database{CAFile: issuer.ca, DSNFile: writeFile(t, issuer.dir, "proxy.dsn", []byte(dsn), 0600)}
	base, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := databaseOrderComponentLogin(base, databaseOrderDirectory)
	if err != nil || directory.ConnConfig.User != "iori_db_order_scope_directory" || directory.MaxConns != 1 {
		t.Fatalf("directory login: %v", err)
	}
	if _, err := assignmentRegistrarDatabase(base); err == nil {
		t.Fatal("proxy gained registrar access")
	}
	if _, err := databaseOrderComponentLogin(base, databaseOrderLogin(99)); err == nil {
		t.Fatal("unregistered component login")
	}
	s, _, _ := newDirectorySnapshot(t)
	if _, err = s.confirm(t.Context(), s.scope); err != nil {
		t.Fatal(err)
	}
	writer, reader, err := dborderowner.ScopeProviderLoginNames(s.scope, 2)
	if err != nil {
		t.Fatal(err)
	}
	pair := dborderowner.ScopeEnrollment{Scope: s.scope, Generation: 2,
		Writer: dborderowner.ScopeLogin{Name: writer, OID: 50}, Reader: dborderowner.ScopeLogin{Name: reader, OID: 51}}
	scoped, err := s.reader(base, pair)
	if err != nil || scoped.ConnConfig.User != reader || scoped.AfterConnect == nil || scoped.MaxConns != 1 ||
		scoped.ConnConfig.Host != base.ConnConfig.Host || scoped.ConnConfig.Password != "" || base.ConnConfig.User != "iori_vault_workload_guard" {
		t.Fatalf("reader mutated the trusted connection or did not pin the role: %v", err)
	}
	for _, edit := range []func(*dborderowner.ScopeEnrollment){
		func(p *dborderowner.ScopeEnrollment) { p.Generation++ },
		func(p *dborderowner.ScopeEnrollment) { p.Reader = p.Writer },
		func(p *dborderowner.ScopeEnrollment) { p.Reader.OID = p.Writer.OID },
		func(p *dborderowner.ScopeEnrollment) { p.Writer.OID = 0 },
		func(p *dborderowner.ScopeEnrollment) { p.Scope.Address.EnvironmentID = "ien-00000000000000002" },
	} {
		different := pair
		edit(&different)
		if _, err := s.reader(base, different); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("directory mismatch: %v", err)
		}
	}
	s.until = time.Now().Add(-time.Second)
	if _, err := s.reader(base, pair); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("expired snapshot selected a role")
	}
}
