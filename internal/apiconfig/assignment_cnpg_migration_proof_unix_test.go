//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestCNPGMigrationDatabaseProofSeparatesCallersAndCurrentVersion(t *testing.T) {
	approval, makeFact := cnpgMigrationProofFixture()
	database := approval.Target.Database
	order, version := database.Order, database.RegisteredVersion
	basis := dborderstatus.Basis{
		InstallationID: order.Key.Scope.InstallationID, Address: order.Key.Scope.Address, RequestID: order.Key.RequestID,
		SourceID: database.SourceID, ControllerSubjectID: "service_account:sva00000000000000001", Class: spec.DatabaseClassPostgresSmall,
		Revision: 3, SpecDigest: database.SourceDigest, AssignmentGeneration: 5, ProtectedTargetsDigest: database.ProviderPlanDigest,
	}
	authority := newDatabaseReferenceTestAuthority(t)
	pair := func(files MTLS) tls.Certificate {
		t.Helper()
		pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	asPeer := func(pair tls.Certificate) AssignmentDatabaseQualificationPeer {
		return AssignmentDatabaseQualificationPeer{URI: pair.Leaf.URIs[0].String(),
			SPKISHA256: sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)}
	}
	const apiURI = "spiffe://database.example/migration-approval"
	api := pair(effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "approval", apiURI, x509.ExtKeyUsageClientAuth, 8))
	foreign := pair(effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "impostor", apiURI, x509.ExtKeyUsageClientAuth, 9))
	proxy := pair(authority.client)
	roots, err := LoadRoots(authority.ca)
	if err != nil {
		t.Fatal(err)
	}
	var otherCalls, readCalls, previewCalls atomic.Int32
	var revoked, stale, replay atomic.Bool
	listener := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair(authority.serving)}, ClientCAs: roots,
			ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, VerifyConnection: func(tls.ConnectionState) error { return nil }},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			otherCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
		}),
	}
	err = attachCNPGMigrationDatabaseProof(listener, order.Key.Scope.InstallationID, []AssignmentDatabaseQualificationPeer{asPeer(proxy), asPeer(api)},
		[]AssignmentDatabaseQualificationPeer{asPeer(api)},
		func(_ context.Context, subject string, got dborderowner.EffectOrder, wantVersion string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
			readCalls.Add(1)
			if got != order || wantVersion != version || subject != approval.SubjectID || revoked.Load() {
				return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
			}
			fact := makeFact()
			if stale.Load() {
				fact.FreshUntil = fact.ObservedAt
			}
			return fact, nil
		},
		func(_ context.Context, subject string, got dborderstatus.Basis, wantVersion string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
			previewCalls.Add(1)
			if got != basis || wantVersion != version || subject != approval.SubjectID || revoked.Load() {
				return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
			}
			fact := makeFact()
			if stale.Load() {
				fact.FreshUntil = fact.ObservedAt
			}
			return fact, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	server := authority.serve(t, authority.serving, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != AssignmentCNPGMigrationPreviewPath || !replay.Load() {
			listener.Handler.ServeHTTP(w, r)
			return
		}
		response := httptest.NewRecorder()
		listener.Handler.ServeHTTP(response, r)
		var previous cnpgMigrationPreviewReply
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &previous) != nil {
			t.Error("could not prepare the preview replay fixture")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		previous.Request.Challenge = uuid.NewString()
		raw, err := json.Marshal(previous)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	cfg := ownerhttp.Config{Origin: server.URL, RootCAs: roots, PeerURI: authority.peerURI,
		PeerSPKISHA256: asPeer(listener.TLSConfig.Certificates[0]).SPKISHA256, Timeout: time.Second}
	for _, client := range []tls.Certificate{proxy, api, foreign} {
		cfg.ClientCertificate = client
		preview, err := NewAssignmentCNPGMigrationPreviewClient(order.Key.Scope.InstallationID, cfg)
		if err != nil {
			t.Fatal(err)
		}
		view, err := preview(t.Context(), approval.SubjectID, basis, version)
		if client.Leaf.Equal(api.Leaf) {
			if err != nil || view.Database != database {
				t.Fatalf("API preview did not derive the exact accepted order: %v", err)
			}
		} else if !errors.Is(err, dborderowner.ErrDenied) || view != (dborderbridge.NativeMigrationDatabaseObservation{}) {
			t.Fatal("another caller reached the private approval preview")
		}
		read, err := NewAssignmentCNPGMigrationDatabaseProofClient(order.Key.Scope.InstallationID, cfg)
		if err != nil {
			t.Fatal(err)
		}
		fact, err := read(t.Context(), approval.SubjectID, order, version)
		if client.Leaf.Equal(foreign.Leaf) {
			if !errors.Is(err, dborderowner.ErrDenied) || fact != (dborderbridge.NativeMigrationDatabaseObservation{}) {
				t.Fatal("unrecognized client read the migration proof")
			}
			continue
		}
		if err != nil || fact.Database != database {
			t.Fatalf("enrolled migration reader did not get the exact order: %v", err)
		}
		other := cfg
		other.Path = "/other-owner"
		other.RequestLimit, other.ResponseLimit = 1024, 1024
		owner, err := ownerhttp.New(other)
		if err != nil {
			t.Fatal(err)
		}
		want := http.StatusForbidden
		if client.Leaf.Equal(api.Leaf) {
			want = http.StatusOK
		}
		if _, status, err := owner.PostStatus(t.Context(), []byte("{}")); err != nil || status != want {
			t.Fatal("migration proof changed the separate existing directory lane")
		}
	}
	if readCalls.Load() != 2 || otherCalls.Load() != 1 || previewCalls.Load() != 1 {
		t.Fatalf("unexpected proof calls: proof %d, previous lane %d, preview %d", readCalls.Load(), otherCalls.Load(), previewCalls.Load())
	}
	cfg.ClientCertificate = api
	preview, err := NewAssignmentCNPGMigrationPreviewClient(order.Key.Scope.InstallationID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	staleBasis := basis
	staleBasis.AssignmentGeneration++
	if _, err := preview(t.Context(), approval.SubjectID, staleBasis, version); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("preview accepted a replacement assignment")
	}
	if _, err := preview(t.Context(), approval.SubjectID, basis, ""); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("preview accepted an unknown registration version")
	}
	if _, err := preview(t.Context(), "service_account:sva00000000000000001", basis, version); !errors.Is(err, dborderowner.ErrDenied) || previewCalls.Load() != 2 {
		t.Fatal("machine subject reached the preview authority")
	}
	replay.Store(true)
	if _, err := preview(t.Context(), approval.SubjectID, basis, version); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("a preview with another challenge was accepted")
	}
	replay.Store(false)
	cfg.ClientCertificate = proxy
	read, err := NewAssignmentCNPGMigrationDatabaseProofClient(order.Key.Scope.InstallationID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(t.Context(), "service_account:sva00000000000000001", order, version); !errors.Is(err, dborderowner.ErrDenied) || readCalls.Load() != 2 {
		t.Fatal("non-human subject reached the authority")
	}
	if _, err := read(t.Context(), approval.SubjectID, order, databaseidentity.RegisteredVersion(time.Now().Add(-time.Hour))); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("the previous registration Version was accepted")
	}
	revoked.Store(true)
	if _, err := preview(t.Context(), approval.SubjectID, basis, version); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("retired grant released a preview")
	}
	if _, err := read(t.Context(), approval.SubjectID, order, version); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("retired grant released database proof")
	}
	revoked.Store(false)
	stale.Store(true)
	if _, err := preview(t.Context(), approval.SubjectID, basis, version); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("preview released an expired database fact")
	}
	if _, err := read(t.Context(), approval.SubjectID, order, version); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("expired proof was accepted")
	}
}

func TestCNPGMigrationStageLeaseReadbackRequiresExactReservedCoordinates(t *testing.T) {
	approval, makeFact := cnpgMigrationProofFixture()
	apprKey, signer := databaseOrderGuardKey(t)
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(apprKey,
		func(_ context.Context, _ string, _ jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
			return cnpgMigrationState(order, version, approval.Target.Job, makeFact())
		})
	if err != nil {
		t.Fatal(err)
	}
	pod := dbordereffect.CNPGMigrationPod{Name: "migrate-pod", UID: uuid.NewString()}
	job := approval.Target.Job
	namespace := approval.Target.Database.Namespace
	broker, err := dbordereffect.NewCNPGMigrationBroker(verifier, func(context.Context, jobledger.Key, dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
		return dbordereffect.CNPGMigrationJobWitness{Pod: pod, Run: jobledger.ActiveRunQuery{
			Gate: job.Gate, Key: job.Key, DefinitionDigest: job.DefinitionDigest, ChangeDigest: job.SpecDigest, JobUID: "73111883-56a6-4be0-a685-968057b1ee34",
			Slot: jobledger.Slot{ClusterID: namespace.ClusterID, Namespace: job.Key.Address.AccountID,
				NamespaceUID: "8bf06c6d-49a0-44d0-8b35-3c638c4a6d7f", Name: jobledger.JobName(job.Key)}},
			ServiceAccountUID: "35e2c638-3618-427f-8f5d-792c38f68ba4", PodAuditID: "f1054762-dcd9-428e-a455-b62da72d9ef4",
			ImageDigest: job.ImageDigest, AdmittedTemplateDigest: job.DefinitionDigest, ValidUntil: time.Now().Add(time.Second)}, nil
	}, func(context.Context, dbordereffect.CNPGMigrationDatabase) (dbordereffect.CNPGMigrationMachineTLS, error) {
		t.Error("read-only lease dispatch requested a private key")
		return dbordereffect.CNPGMigrationMachineTLS{}, dborderowner.ErrUnavailable
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	leaseKey, err := broker.Prepare(t.Context(), approval, ed25519.Sign(signer, msg), pod)
	if err != nil {
		t.Fatal(err)
	}
	request := migrationLeaseRequest(leaseKey, approval)
	authority := newDatabaseReferenceTestAuthority(t)
	caller := AssignmentDatabaseQualificationPeer{URI: authority.clientLeaf.URIs[0].String(),
		SPKISHA256: sha256.Sum256(authority.clientLeaf.RawSubjectPublicKeyInfo)}
	var phase atomic.Int32
	read := cnpgMigrationLeaseReadbackHandler(caller, func(_ context.Context, got dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
		if got != request {
			return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
		}
		record := dbordereffect.CNPGMigrationLeaseRecord{Request: got, Version: 2, Phase: dbordereffect.CNPGMigrationIssued, LoginOID: 19001}
		if phase.Load() != 0 {
			record.Phase = dbordereffect.CNPGMigrationClosing
			record.Version++
		}
		return record, nil
	})
	server := authority.serve(t, authority.serving, read.ServeHTTP)
	roots, err := LoadRoots(authority.ca)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := loadKeyPair(authority.client.CertificateFile, authority.client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewAssignmentCNPGMigrationStageLeaseReader(ownerhttp.Config{Origin: server.URL, RootCAs: roots, PeerURI: authority.peerURI,
		PeerSPKISHA256: sha256.Sum256(server.TLS.Certificates[0].Leaf.RawSubjectPublicKeyInfo), ClientCertificate: cert, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	handler := &AssignmentCNPGJobMigrationDelivery{config: AssignmentCNPGJobMigrationDeliveryConfig{ReadLease: client}}
	if err := handler.readIssuedMigration(t.Context(), request); err != nil {
		t.Fatalf("exact issued lease not confirmed: %v", err)
	}
	foreign := request
	foreign.ExpiresAt = foreign.ExpiresAt.Add(time.Second)
	if _, err := client(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("readback accepted a different expiration")
	}
	phase.Store(1)
	if err := handler.readIssuedMigration(t.Context(), request); err == nil {
		t.Fatal("closing lease allowed network delivery")
	}
}

func TestCNPGMigrationStateReaderChecksCurrentJobOnBothSidesOfTheDatabase(t *testing.T) {
	approval, makeFact := cnpgMigrationProofFixture()
	job, database := approval.Target.Job, approval.Target.Database
	for _, name := range []string{"confirmed", "job changes", "another version"} {
		t.Run(name, func(t *testing.T) {
			var reads int
			reader, err := NewAssignmentCNPGMigrationStateReader(
				func(_ context.Context, key jobledger.Key) (dbordereffect.CNPGMigrationJob, error) {
					reads++
					if key != job.Key {
						t.Fatal("a different Job was observed")
					}
					current := job
					if reads == 2 && name == "job changes" {
						current.Gate.Pair.Generation++
					}
					return current, nil
				},
				func(_ context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
					if reads != 1 || subject != approval.SubjectID || order != database.Order || version != database.RegisteredVersion {
						t.Fatal("database proof was not bound to the initial Job and exact human query")
					}
					fact := makeFact()
					if name == "another version" {
						fact.Database.RegisteredVersion = databaseidentity.RegisteredVersion(time.Now().Add(-time.Hour))
					}
					return fact, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			out, err := reader(t.Context(), approval.SubjectID, job.Key, database.Order, database.RegisteredVersion)
			if reads != 2 {
				t.Fatal("Job was not observed before and after the database proof")
			}
			if name == "confirmed" {
				if err != nil || out.Target != approval.Target {
					t.Fatalf("exact live migration target rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, dborderowner.ErrDenied) || out != (dbordereffect.CNPGMigrationState{}) {
				t.Fatalf("conflicting read produced a migration target: %v", err)
			}
		})
	}
}

func cnpgMigrationProofFixture() (dbordereffect.CNPGMigrationApproval, func() dborderbridge.NativeMigrationDatabaseObservation) {
	scope := directoryWireSelection().Scope
	addr := scope.Address
	now := time.Now().UTC().Truncate(time.Second)
	digest := func(ch string) string { return "sha256:" + strings.Repeat(ch, 64) }
	ns := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString()}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	database := dbordereffect.CNPGMigrationDatabase{
		Order: order, Namespace: ns, Resources: dborderowner.Resources{NamespaceUID: ns.NamespaceUID, ClusterID: ns.ClusterID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, addr.AccountID, addr.ProjectID, addr.ApplicationID, addr.EnvironmentID, order.Key.RequestID),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute)), SourceRevision: "1", SourceDigest: digest("a"), ProviderPlanDigest: digest("b"),
	}
	addr.EnvironmentID = "ien-00000000000000002"
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: addr, ComponentID: "migrate", RunKey: "migration.1"}
	job := dbordereffect.CNPGMigrationJob{Key: key, SpecDigest: digest("c"), DefinitionDigest: digest("d"), ImageDigest: digest("e"),
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, Address: addr, OwnerID: "owner", TargetID: "native-jobs"},
			ControllerID: "controller", Open: true, Pair: jobledger.Pair{Generation: 2, Revision: 3, TargetsDigest: digest("f")}}}
	approval := dbordereffect.CNPGMigrationApproval{Target: dbordereffect.CNPGMigrationTarget{Job: job, Database: database},
		DecisionID: uuid.NewString(), SubjectID: "user:usr00000000000000001", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	return approval, func() dborderbridge.NativeMigrationDatabaseObservation {
		now := time.Now().UTC()
		return dborderbridge.NativeMigrationDatabaseObservation{Database: database, ServerLeafDERSHA256: digest("1"),
			ObservedAt: now, FreshUntil: now.Add(time.Second), ValidUntil: now.Add(3 * time.Minute)}
	}
}
