// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoPublicationActivationRequiresExactLiveWriter(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*kindidentity.BaoDatabaseDataPKIConfirmation)
		want   error
	}{
		{name: "exact proof"},
		{name: "different request", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Publication.Key.RequestID = "other"
		}, want: dborderowner.ErrDenied},
		{name: "different application", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.Scope.Address.ApplicationID = "iap-00000000000000002"
		}, want: dborderowner.ErrDenied},
		{name: "different publication digest", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Publication.SourceDigest = "sha256:" + strings.Repeat("2", 64)
		}, want: dborderowner.ErrDenied},
		{name: "different assignment", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.AssignmentID = "replacement-target"
		}, want: dborderowner.ErrDenied},
		{name: "different assignment generation", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.AssignmentGeneration++
		}, want: dborderowner.ErrDenied},
		{name: "different assignment revision", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.AssignmentRevision++
		}, want: dborderowner.ErrDenied},
		{name: "different service account", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.WorkloadServiceAccountID = "sva0123456789abcdefh"
		}, want: dborderowner.ErrDenied},
		{name: "different workload client", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.WorkloadClientID = "soc0123456789abcdefh"
		}, want: dborderowner.ErrDenied},
		{name: "different writer session", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.WriterSessionID = "1bf8e2ff-9319-4299-9728-2e0c0716148f"
		}, want: dborderowner.ErrDenied},
		{name: "different WAL epoch", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.WALGeneration++
		}, want: dborderowner.ErrDenied},
		{name: "different mount incarnation", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Publication.Enrollment.MountAccessor = "kv_different"
		}, want: dborderowner.ErrDenied},
		{name: "different OpenBao key", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.ServerSPKISHA256 = sha256.Sum256([]byte("another key"))
		}, want: dborderowner.ErrDenied},
		{name: "stale read", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.ObservedAt = time.Now().Add(-time.Second)
		}, want: dborderowner.ErrUnavailable},
		{name: "expired read", change: func(f *kindidentity.BaoDatabaseDataPKIConfirmation) {
			f.Assignment.ValidUntil = time.Now()
		}, want: dborderowner.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			activator, receipt, observation := openBaoPublicationActivationFixture()
			ctx := t.Context()
			read := func(_ context.Context, key dborderowner.Key) (kindidentity.BaoDatabaseDataPKIConfirmation, error) {
				if key != receipt.Key {
					t.Fatal("read a different order")
				}
				observation.Assignment.ObservedAt = time.Now()
				observation.Assignment.ValidUntil = observation.Assignment.ObservedAt.Add(time.Second)
				if test.change != nil {
					test.change(&observation)
				}
				return observation, nil
			}
			if _, err := activator.confirm(ctx, receipt, read); !errors.Is(err, test.want) {
				t.Fatalf("confirmation returned %v, expected %v", err, test.want)
			}
		})
	}
}

func TestOpenBaoPublicationActivationRejectsUnscopedReceipt(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*kindidentity.BaoDatabasePublicationReceipt)
		want   error
	}{
		{name: "exact receipt"},
		{name: "any environment", change: func(r *kindidentity.BaoDatabasePublicationReceipt) {
			r.Key.Scope.Address.EnvironmentID = "*"
		}, want: dborderowner.ErrDenied},
		{name: "any binding path", change: func(r *kindidentity.BaoDatabasePublicationReceipt) {
			r.Data.Pin.Path = "database/data/runtime/*"
		}, want: dborderowner.ErrDenied},
		{name: "different account", change: func(r *kindidentity.BaoDatabasePublicationReceipt) {
			r.Key.Scope.Address.AccountID = "another"
		}, want: dborderowner.ErrDenied},
		{name: "different provider generation", change: func(r *kindidentity.BaoDatabasePublicationReceipt) {
			r.Data.Pin.Enrollment.Enrollment.Generation = "1bf8e2ff-9319-4299-9728-2e0c0716148f"
		}, want: dborderowner.ErrDenied},
		{name: "expired receipt", change: func(r *kindidentity.BaoDatabasePublicationReceipt) {
			r.Assignment.ValidUntil = time.Now()
		}, want: dborderowner.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			activator, receipt, _ := openBaoPublicationActivationFixture()
			if test.change != nil {
				test.change(&receipt)
			}
			if err := activator.validateReceipt(receipt, time.Now()); !errors.Is(err, test.want) {
				t.Fatalf("receipt validation returned %v, expected %v", err, test.want)
			}
		})
	}
}

func openBaoPublicationActivationFixture() (OpenBaoPublicationActivation, kindidentity.BaoDatabasePublicationReceipt,
	kindidentity.BaoDatabaseDataPKIConfirmation,
) {
	scope := dborderowner.Scope{InstallationID: "kind-fixture", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	key := dborderowner.Key{Scope: scope, RequestID: "initial"}
	source := databaseidentity.SourceID(scope.InstallationID, scope.Address.AccountID, scope.Address.ProjectID,
		scope.Address.ApplicationID, scope.Address.EnvironmentID, key.RequestID)
	vault := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth}
	enrollment := databaseidentity.OpenBaoEnrollment{
		Generation: "11111111-1111-4111-8111-111111111111", MountAccessor: "kv_fixture", NamespaceID: "jB23x",
	}
	server := sha256.Sum256([]byte("server"))
	a := OpenBaoPublicationActivation{registry: dborderowner.Config{
		Scope: scope, ClusterID: "database", NamespaceUID: "11111111-1111-4111-8111-111111111112",
		Vault: vault, VaultPathPrefix: "database/data/runtime", EnvironmentScoped: true,
	}, enrollment: enrollment, serverSPKISHA256: server}
	now := time.Now()
	assignment := kindidentity.DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: enrollment.Generation,
		AssignmentID: "target", AssignmentGeneration: 2, AssignmentRevision: 3, WALGeneration: 4,
		WorkloadServiceAccountID: "sva0123456789abcdefg", WorkloadClientID: "soc0123456789abcdefg",
		WriterSessionID: "1bf8e2ff-9319-4299-9728-2e0c0716148d", ObservedAt: now, ValidUntil: now.Add(time.Second)}
	ref := workloaddelivery.Reference{Path: a.registry.VaultPathPrefix + "/" + source, Version: "1"}
	p := dborderowner.Publication{Key: key, SourceDigest: "sha256:" + strings.Repeat("1", 64),
		Vault: vault, Enrollment: enrollment, PublishedAt: now.UTC(),
		Resources: dborderowner.Resources{ClusterID: a.registry.ClusterID, NamespaceUID: a.registry.NamespaceUID},
		Binding:   dborderowner.Binding{SourceID: source, LogicalVersion: "initial", Reference: ref}}
	receipt := kindidentity.BaoDatabasePublicationReceipt{Key: key, SourceDigest: p.SourceDigest, Assignment: assignment,
		Data: dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: dborderowner.OpenBaoDatabaseDataFencePin{
			Scope: scope, Vault: vault, Path: ref.Path, ServerSPKISHA256: server,
			Enrollment: dborderowner.OpenBaoDatabaseDataIssuerEnrollment{
				SourceID: source, Enrollment: enrollment, TokenTTL: dborderowner.OpenBaoDatabaseDataMaxTokenTTL,
			},
		}},
	}
	return a, receipt, kindidentity.BaoDatabaseDataPKIConfirmation{Assignment: assignment, Publication: p, ServerSPKISHA256: server}
}
