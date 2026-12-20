//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestDatabasePublicationActivationUnavailableOnOldDirectory(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	sessions.activation = &assignmentDatabasePublicationActivation{}
	cfg, platform, metadata, _, _ := publicationDirectoryTLS(t, f, sessions)
	cfg.PublicationPeer.Address = fenceproof.Address{}
	cfg.PublicationPeer.UseActiveAssignment = true
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, server).URL
	platform.Origin, metadata.Origin = endpoint, endpoint
	platform.PeerSPKISHA256 = sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	for _, test := range []struct {
		transport ownerhttp.Config
		status    int
	}{{platform, http.StatusForbidden}, {metadata, http.StatusNotFound}} {
		client := publicationRawClient(t, test.transport, kindidentity.BaoDatabasePublicationActivationPath)
		if _, status, err := client.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != test.status {
			t.Fatalf("controller still serves publication activation: HTTP %d, %v", status, err)
		}
	}
}

func TestDatabasePublicationActivationReconcilesExactPendingReceipt(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	base := publicationDirectoryObservation(f)
	var executions, results int
	register := func() func() {
		t.Helper()
		release, err := sessions.registerWriter(ctx, f.session, func(_ context.Context, key dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if key != base.Publication.Key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrDenied
			}
			current := base
			current.ObservedAt = time.Now().UTC()
			current.ValidUntil = current.ObservedAt.Add(2 * time.Second)
			return current, nil
		}, func(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt, read OpenBaoPublicationAuthorityRead) error {
			current, err := read(ctx, receipt.Key)
			if err != nil || current.Publication != base.Publication || current.Assignment.WriterSessionID != receipt.Assignment.WriterSessionID {
				return dborderowner.ErrUnavailable
			}
			executions++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		return release
	}
	release := register()
	fact, err := sessions.confirmPublication(ctx, base.Publication.Key)
	if err != nil {
		t.Fatal(err)
	}
	receipt := publicationActivationWireReceipt(t, fact)
	sessions.activationClient = func(context.Context) (kindidentity.DatabasePublicationActivationPull, kindidentity.DatabasePublicationActivationComplete, error) {
		return func(_ context.Context, scope dborderowner.Scope, writer string) (*kindidentity.BaoDatabasePublicationReceipt, error) {
				if scope != receipt.Key.Scope || writer == "" {
					return nil, dborderowner.ErrDenied
				}
				return &receipt, nil
			}, func(live context.Context, given kindidentity.BaoDatabasePublicationReceipt) error {
				if deadline, _ := live.Deadline(); given != receipt || deadline.After(receipt.Assignment.ValidUntil) {
					t.Fatal("writer would complete a different receipt or extend its lifetime")
				}
				results++
				if results == 1 {
					return dborderowner.ErrUnavailable // Effect committed, result submission lost.
				}
				return nil
			}, nil
	}
	if err := sessions.reconcilePublicationActivation(ctx, f.session.Scope); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("lost result: %v", err)
	}
	if err := sessions.reconcilePublicationActivation(ctx, f.session.Scope); err != nil || executions != 2 || results != 2 {
		t.Fatalf("exact retry did not finish: %d executions, %d results, %v", executions, results, err)
	}
	valid := receipt
	receipt.Assignment.ObservedAt = time.Now().Add(-2 * time.Second)
	receipt.Assignment.ValidUntil = time.Now().Add(-time.Nanosecond)
	if err := sessions.reconcilePublicationActivation(ctx, f.session.Scope); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("expired receipt: %v", err)
	}
	receipt = valid
	release()
	register()
	if err := sessions.reconcilePublicationActivation(ctx, f.session.Scope); !errors.Is(err, dborderowner.ErrDenied) || executions != 2 || results != 2 {
		t.Fatalf("replacement writer reused the old receipt: %v", err)
	}
}

func TestDatabasePublicationActivationCancelsWhileWriterWithdraws(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	base := publicationDirectoryObservation(f)
	started, withdrawn, acknowledged := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release, err := sessions.registerWriter(ctx, f.session, func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
		current := base
		current.ObservedAt = time.Now().UTC()
		current.ValidUntil = current.ObservedAt.Add(2 * time.Second)
		return current, nil
	}, func(read context.Context, _ kindidentity.BaoDatabasePublicationReceipt, _ OpenBaoPublicationAuthorityRead) error {
		close(started)
		<-read.Done()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fact, err := sessions.confirmPublication(ctx, base.Publication.Key)
	if err != nil {
		t.Fatal(err)
	}
	receipt := publicationActivationWireReceipt(t, fact)
	result := make(chan error, 1)
	go func() {
		result <- sessions.activatePublication(ctx, receipt, func(context.Context) error {
			close(acknowledged)
			return nil
		})
	}()
	waitDatabaseOrderRuntime(t, ctx, started)
	go func() {
		release()
		close(withdrawn)
	}()
	waitDatabaseOrderRuntime(t, ctx, withdrawn)
	select {
	case err := <-result:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("withdrawal returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("activation did not return on writer withdrawal")
	}
	select {
	case <-acknowledged:
		t.Fatal("acknowledged activation after withdrawal")
	default:
	}
}

func publicationActivationWireReceipt(t *testing.T, current kindidentity.BaoDatabaseDataPKIConfirmation) kindidentity.BaoDatabasePublicationReceipt {
	t.Helper()
	p := current.Publication
	source, path := p.Binding.SourceID, p.Binding.Reference.Path
	read := dborderowner.OpenBaoBindingRead{Scope: p.Key.Scope, Vault: p.Vault,
		Path: strings.Replace(path, "/data/", "/subkeys/", 1), Version: "1"}
	metadata, err := kindidentity.BaoDatabaseMetadataPin(read, strings.TrimSuffix(path, "/"+source), p.Enrollment, current.ServerSPKISHA256)
	if err != nil {
		t.Fatal(err)
	}
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(p.Enrollment.Generation, source)
	if err != nil {
		t.Fatal(err)
	}
	return kindidentity.BaoDatabasePublicationReceipt{Key: p.Key, SourceDigest: p.SourceDigest, Assignment: current.Assignment, Metadata: metadata,
		Data: dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: dborderowner.OpenBaoDatabaseDataFencePin{Scope: p.Key.Scope,
			Vault: p.Vault, Path: path, Role: role, ServerSPKISHA256: current.ServerSPKISHA256,
			Enrollment: dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: source, Enrollment: p.Enrollment,
				AuthMountAccessor: "auth_cert_fixture", EntityID: uuid.NewString() + "." + p.Enrollment.NamespaceID,
				AliasID: uuid.NewString() + "." + p.Enrollment.NamespaceID, CertificateSHA256: sha256.Sum256([]byte("issued certificate")),
				TokenTTL: dborderowner.OpenBaoDatabaseDataMaxTokenTTL}}},
	}
}
