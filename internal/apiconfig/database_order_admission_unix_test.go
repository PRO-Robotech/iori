//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeDatabaseOrderAdmissionOverMutualTLS(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	const issuerURI, writerURI = "spiffe://provider.example/order-admission", "spiffe://provider.example/order-writer"
	issuer := effectTestCertificate(t, dir, ca, caKey, "order-admission", issuerURI, x509.ExtKeyUsageServerAuth, 88)
	writer := orderAdmissionTestClientPair(t, dir, ca, caKey, "order-writer", writerURI, 89)
	foreign := orderAdmissionTestClientPair(t, dir, ca, caKey, "foreign-writer", writerURI, 90)
	authority, source := orderAdmissionTestProfile(t)
	var calls atomic.Int32
	var allowed atomic.Bool
	allowed.Store(true)
	authority.Authorize = func(_ context.Context, fact dborderowner.Admission) (bool, time.Time, error) {
		calls.Add(1)
		if fact.Key != source.Key {
			t.Error("foreign order reached provider policy")
		}
		return allowed.Load(), time.Now().Add(5 * time.Second), nil
	}
	issuerConfig := NativeDatabaseOrderAdmissionRuntime{
		Authority: authority, PeerURI: writerURI, PeerSPKI: sha256.Sum256(writer.Leaf.RawSubjectPublicKeyInfo),
		Listen: ControllerListener{Address: "127.0.0.1:1", CertificateFile: issuer.CertificateFile, KeyFile: issuer.KeyFile, ClientCAFile: ca},
	}
	server, err := databaseOrderAdmissionSignerListener(issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS = server.TLSConfig
	endpoint.Config.ErrorLog = server.ErrorLog
	endpoint.StartTLS()
	defer endpoint.Close()
	profile := ownerhttp.Config{Origin: endpoint.URL, PeerURI: issuerURI, ClientCertificate: writer, RootCAs: roots}
	runtime := NativeDatabaseOrderRuntime{
		Owner:          dborderbridge.NativeOwnerConfig{ControllerID: "controller", Registry: dborderowner.Config{Scope: source.Key.Scope}},
		OrderAdmission: &profile,
	}
	if err := runtime.loadOrderAdmission(); err != nil {
		t.Fatal(err)
	}
	fact, proof, err := runtime.Owner.Admission.Admit(t.Context(), source)
	if err != nil || !source.MatchesAdmission(fact) {
		t.Fatalf("the enrolled writer did not receive a decision: %v", err)
	}
	verifier, err := dborderproof.NewVerifier(authority.Settings, map[dborderproof.Role]dborderproof.VerificationKey{
		dborderproof.AdmissionRole: {Issuer: authority.Key.Issuer, KeyID: authority.Key.KeyID, PublicKey: authority.Key.PrivateKey.Public().(ed25519.PublicKey)},
	}, dborderproof.Checks{Admission: func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
		return true, time.Now().Add(5 * time.Second), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.VerifyAdmission(t.Context(), fact, proof)
	if err != nil || !time.Now().Before(verified.ValidUntil) {
		t.Fatalf("proof from the remote signer did not verify: %v", err)
	}

	allowed.Store(false)
	if _, proof, err := runtime.Owner.Admission.Admit(t.Context(), source); !errors.Is(err, dborderowner.ErrDenied) || len(proof) != 0 {
		t.Fatalf("a withdrawn policy received an admission: %v", err)
	}
	foreignSource := source
	foreignSource.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
	wrongScope, err := newDatabaseOrderAdmissionClient(foreignSource.Key.Scope, "controller", profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrongScope.Admit(t.Context(), foreignSource); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the signer accepted an order in another scope: %v", err)
	}
	profile.ClientCertificate = foreign
	wrongWriter, err := newDatabaseOrderAdmissionClient(source.Key.Scope, "controller", profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrongWriter.Admit(t.Context(), source); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("a writer with the enrolled URI and wrong SPKI reached the signer: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("provider policy called %d times, want 2", got)
	}
}

func orderAdmissionTestClientPair(t *testing.T, dir, ca, caKey, name, uri string, serial int64) tls.Certificate {
	t.Helper()
	cert := effectTestCertificate(t, dir, ca, caKey, name, uri, x509.ExtKeyUsageClientAuth, serial)
	pair, err := tls.LoadX509KeyPair(cert.CertificateFile, cert.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

type orderAdmissionTestTarget struct{ value *ioriv1.ControllerTarget }

func (r orderAdmissionTestTarget) BoundController() (string, string) { return "controller", "account" }

func (r orderAdmissionTestTarget) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return proto.CloneOf(r.value), nil
}

func orderAdmissionTestProfile(t *testing.T) (dborderbridge.NativeAdmissionConfig, dborderbridge.SourceOrder) {
	t.Helper()
	address := store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := dborderowner.Scope{InstallationID: "installation", Address: address}
	desired := &ioriv1.ApplicationSpec{SchemaVersion: "2",
		DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "notes", Class: spec.DatabaseClassPostgresSmall}},
		Components: []*ioriv1.ComponentSpec{{ComponentId: "worker", Kind: "worker",
			Image: "registry.example/worker@sha256:" + strings.Repeat("a", 64)}},
	}
	normalized, err := spec.NormalizeV1(desired, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	targets := []store.FenceTarget{{Kind: "workloads", TargetID: "workload"}}
	_, targetDigest, _ := store.CanonicalFenceTargets(targets)
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 2, Revision: proto.Int64(3), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		Current:   &ioriv1.SpecSnapshot{Revision: 3, Spec: normalized.Spec, NormalizationVersion: spec.Version4, SpecDigest: normalized.Digest},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: targets[0].Kind, TargetId: targets[0].TargetID}},
		ProtectedTargetsDigest: targetDigest,
	}
	const subject = "service_account:controller"
	return dborderbridge.NativeAdmissionConfig{
			Targets: orderAdmissionTestTarget{value: target},
			Settings: dborderproof.Settings{
				Scope: scope, Audience: "database-owner", ControllerSubjectID: subject,
				CNPGWriter:    dborderproof.Principal{Name: "db-writer", UID: "00000000-0000-4000-8000-000000000001"},
				BindingWriter: dborderproof.Principal{Name: "bao-writer", UID: "00000000-0000-4000-8000-000000000002"},
				ClusterID:     "cluster", NamespaceUID: "00000000-0000-4000-8000-000000000003",
				Vault: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
			},
			Key: dborderproof.SigningKey{Issuer: "provider", KeyID: "admission", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))},
		}, dborderbridge.SourceOrder{
			Key: dborderowner.Key{Scope: scope, RequestID: "notes"}, Class: spec.DatabaseClassPostgresSmall, ControllerSubjectID: subject,
			AssignmentGeneration: 2, SpecRevision: 3, SpecDigest: normalized.Digest, ProtectedTargetsDigest: targetDigest,
		}
}
