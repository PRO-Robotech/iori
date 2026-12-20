//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbmigrationapi"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestDatabaseMigrationProfileRequiresExactInstalledJobAuthorities(t *testing.T) {
	const account, controller = "acc00000000000000001", "sva00000000000000001"
	const audience = "https://openbao.prt-openbao.svc.cluster.local:8200/workload"
	fixture := func() Config {
		return Config{
			InstallationID: "iori-mvp",
			Runtime: RuntimeConfig{KanameAuthorities: &KanameAuthorities{},
				WorkloadEnrollment: &workloadEnrollmentConfig{ClusterID: "iori-kind", VaultAudience: audience}},
			Platform: PlatformConfig{
				Placement: PlacementConfig{InitialWorkload: &InitialWorkloadPlacementConfig{
					AccountID: account, ControllerID: controller, WorkloadTargetID: "initial-workload", JobTargetID: "native-jobs"}},
				Evidence: EvidenceConfig{InitialWorkloadReadback: &initialWorkloadStatusReadbackConfig{}, NativeJobOutcome: &Database{}},
			},
			VaultProjectionAuthority: &VaultProjectionAuthorityConfig{NativeWorkloads: &nativeVaultWorkloads{
				ControllerHomeAccountID: account, ControllerSubjectID: controller, TargetID: "initial-workload", JobTargetID: "native-jobs"}},
		}
	}
	config := fixture()
	got, err := config.databaseMigrationProfile()
	if err != nil || got.InstallationID != "iori-mvp" || got.ClusterID != "iori-kind" || got.Audience != audience ||
		got.OwnerID != "native-jobs" || got.Installation.TargetID != "native-jobs" ||
		got.Installation.ControllerSubjectID != controller || got.Installation.ControllerHomeAccountID != account {
		t.Fatalf("unexpected migration authority: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*Config)
	}{
		{"no Job outcome", func(c *Config) { c.Platform.Evidence.NativeJobOutcome = nil }},
		{"no Kaname authority", func(c *Config) { c.Runtime.KanameAuthorities = nil }},
		{"workload token instead of Vault audience", func(c *Config) { c.Runtime.WorkloadEnrollment.VaultAudience = kindDeliveryAudience }},
		{"different account", func(c *Config) {
			c.VaultProjectionAuthority.NativeWorkloads.ControllerHomeAccountID = "acc00000000000000002"
		}},
		{"different controller", func(c *Config) {
			c.VaultProjectionAuthority.NativeWorkloads.ControllerSubjectID = "sva00000000000000002"
		}},
		{"different Job target", func(c *Config) { c.VaultProjectionAuthority.NativeWorkloads.JobTargetID = "initial-workload" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fixture()
			test.change(&config)
			if _, err := config.databaseMigrationProfile(); err == nil {
				t.Fatal("mismatched authority accepted")
			}
		})
	}
	profile := databaseMigrationConfig{SigningSeedFile: installedMigrationApprovalSeed, ApprovalPeerSPKIFile: installedMigrationApprovalSPKI}
	if got, err := profile.load(config); got != nil || err == nil {
		t.Fatal("migration configured without the native database provider")
	}
}

func TestDatabaseMigrationSignerMatchesPublishedKey(t *testing.T) {
	dir := protectedFixtureDir(t)
	seed := [ed25519.SeedSize]byte{7}
	expected := ed25519.NewKeyFromSeed(seed[:])
	public := func(name string, key ed25519.PrivateKey) string {
		return writeFile(t, dir, name, []byte(base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))), 0644)
	}
	publicFile := public("approval.pub", expected)
	raw := writeFile(t, dir, "approval.seed", seed[:], 0600)
	certManagerKey, err := x509.MarshalPKCS8PrivateKey(expected)
	if err != nil {
		t.Fatal(err)
	}
	pemFile := writeFile(t, dir, "approval.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: certManagerKey}), 0600)
	for _, path := range []string{raw, pemFile} {
		key, err := loadDatabaseMigrationSigningKey(path, publicFile)
		if err != nil || !key.Equal(expected) {
			t.Fatalf("valid migration signing key rejected: %v", err)
		}
	}
	empty := [ed25519.SeedSize]byte{}
	emptyFile := writeFile(t, dir, "empty.seed", empty[:], 0600)
	emptyPublic := public("empty.pub", ed25519.NewKeyFromSeed(empty[:]))
	if key, err := loadDatabaseMigrationSigningKey(raw, emptyPublic); key != nil || err == nil {
		t.Fatal("a signing key different from the published key was accepted")
	}
	if key, err := loadDatabaseMigrationSigningKey(emptyFile, emptyPublic); key != nil || err == nil {
		t.Fatal("an empty seed was accepted")
	}
}

func TestDatabaseMigrationClientsConfirmReceiptAndCancelPreview(t *testing.T) {
	fixture := newInstalledJobMigrationFixture(t)
	approval := fixture.approval
	database := approval.Target.Database
	key, version := database.Order.Key, database.RegisteredVersion
	basis := dborderstatus.Basis{InstallationID: key.Scope.InstallationID, Address: key.Scope.Address, RequestID: key.RequestID,
		SourceID: database.SourceID, ControllerSubjectID: "service_account:" + approval.Target.Job.Gate.ControllerID,
		Class: spec.DatabaseClassPostgresSmall, Revision: 3, SpecDigest: database.SourceDigest, AssignmentGeneration: 5,
		ProtectedTargetsDigest: database.ProviderPlanDigest}
	authority := newDatabaseReferenceTestAuthority(t)
	apiFiles := effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "migration-api",
		installedDatabaseStatusCaller, x509.ExtKeyUsageClientAuth, 11)
	api, err := loadKeyPair(apiFiles.CertificateFile, apiFiles.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := LoadRoots(authority.ca)
	if err != nil {
		t.Fatal(err)
	}
	apiPeer := AssignmentDatabaseQualificationPeer{URI: installedDatabaseStatusCaller,
		SPKISHA256: sha256.Sum256(api.Leaf.RawSubjectPublicKeyInfo)}
	var waitForClose atomic.Bool
	started := make(chan struct{})
	preview := cnpgMigrationPreviewHandler(key.Scope.InstallationID, apiPeer,
		func(ctx context.Context, subject string, request dborderstatus.Basis, registered string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
			if subject != approval.SubjectID || request != basis || registered != version {
				return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrDenied
			}
			if waitForClose.Load() {
				close(started)
				<-ctx.Done()
				return dborderbridge.NativeMigrationDatabaseObservation{}, dborderowner.ErrUnavailable
			}
			return fixture.observation(), nil
		})
	serve := func(files MTLS, uri string, handler http.HandlerFunc) ownerhttp.Config {
		leaf := scopedOwnerTestLeaf(t, files)
		server := authority.serve(t, files, handler)
		return ownerhttp.Config{Origin: server.URL, PeerURI: uri, PeerSPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo),
			ClientCertificate: api, RootCAs: roots, Timeout: 3 * time.Second}
	}
	provider := serve(authority.serving, authority.peerURI, preview.ServeHTTP)
	proxyFiles := effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "migration-proxy",
		installedDatabaseMetadataURI, x509.ExtKeyUsageServerAuth, 12)
	proxy := serve(proxyFiles, installedDatabaseMetadataURI, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != jobplatform.NativeJobMigrationApprovalWritePath || !r.TLS.PeerCertificates[0].Equal(api.Leaf) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest := sha256.Sum256(raw)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "operation": "writeNativeJobMigrationApproval",
			"requestDigest": "sha256:" + hex.EncodeToString(digest[:]), "observedAt": time.Now().UTC(), "outcome": "approved",
			"data": map[string]any{"selection": fixture.evidence.Selection, "receipt": json.RawMessage(fixture.evidence.Receipt)}})
	})
	config, err := openDatabaseMigrationClients(dbmigrationapi.Config{InstallationID: key.Scope.InstallationID}, provider, proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(config.Close)
	view, err := config.ReadDatabase(t.Context(), approval.SubjectID, basis, version)
	if err != nil || view.Database != database {
		t.Fatalf("API did not read the enrolled provider: %v", err)
	}
	retry := approval
	retry.IssuedAt = retry.IssuedAt.Add(time.Second)
	retry.ExpiresAt = retry.ExpiresAt.Add(time.Second)
	repeated := signInstalledJobMigration(t, retry, fixture.signer)
	target := installedJobMigrationTarget(fixture.query)
	saved, err := config.PutApproval(t.Context(), target, repeated)
	if err != nil || !bytes.Equal(saved.Receipt, fixture.evidence.Receipt) || bytes.Equal(saved.Receipt, repeated.Receipt) {
		t.Fatalf("API did not return the committed receipt: %v", err)
	}
	if _, err := config.StateReader(nil, nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("migration state reader accepted missing authorities: %v", err)
	}

	waitForClose.Store(true)
	finished := make(chan error, 1)
	go func() {
		_, err := config.ReadDatabase(t.Context(), approval.SubjectID, basis, version)
		finished <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("migration preview did not reach the provider")
	}
	config.Close()
	select {
	case err := <-finished:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("preview survived shutdown: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not cancel the pending preview")
	}
	if _, err := config.PutApproval(t.Context(), target, repeated); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("approval transport survived shutdown: %v", err)
	}
}
