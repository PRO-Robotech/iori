// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/testopenbao"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	nativeDeploymentInstallation  = "installation-a"
	nativeDeploymentVaultAudience = "urn:iori:vault:profile-11"
)

// TestNativeDeploymentProjectionPostgresJoin keeps the native ACL instance
// alive across the external rendered Deployment and PostgreSQL Plan join.
// The projection journal uses real PostgreSQL with the isolated WAL fixture.
func TestNativeDeploymentProjectionPostgresJoin(t *testing.T) {
	executable := nativeProjectionJoinExecutable(t)
	fixture := openNativeDeploymentProjection(t, testopenbao.Config{
		Issuer: "https://kaname.test/federation", Audience: nativeDeploymentVaultAudience, ServiceAccountID: "native-fixture",
		Target: nativeDeploymentConfigTarget("account-a", "project-a", "iap-00000000000000001"),
	})
	runNativeProjectionJoin(t, executable, fixture.bao, fixture.measured)
	fixture.verifyCurrent(t)
	t.Logf("joined Deployment and PostgreSQL Plan with the measured OpenBao ACL %s at revision %d", fixture.measured.Digest, fixture.measured.Number)
}

func nativeDeploymentConfigTarget(account, project, app string) vaultkv.Target {
	return vaultkv.Target{AccountID: account, ProjectID: project, ApplicationID: app,
		EnvironmentID: "ien-00000000000000001", Kind: vaultkv.KindConfig, ResourceID: "icf-00000000000000001", Version: 2}
}

type nativeDeploymentProjection struct {
	bao       *testopenbao.Fixture
	journal   *PostgresReader
	reader    *Reader
	database  *pgxpool.Pool
	wal       *journalTestWAL
	key       ProjectionKey
	measured  Revision
	clusterID string
}

func openNativeDeploymentProjection(t *testing.T, options testopenbao.Config) nativeDeploymentProjection {
	t.Helper()
	if os.Getenv("IORI_OPENBAO_NATIVE_BINARY") == "" || !filepath.IsAbs(os.Getenv("IORI_DL01_SOCKET")) {
		t.Fatal("native Deployment projection requires pinned OpenBao and the isolated PostgreSQL socket")
	}
	var kv vaultkv.Client
	path, err := kv.Path(options.Target)
	if err != nil {
		t.Fatal("invalid canonical native Deployment Config selection")
	}
	options.KVMount = "iori"
	options.DataPath = options.KVMount + "/data/" + path
	options.Data = map[string]string{"mode": "native-deployment-fixture"}
	bao := testopenbao.Open(t, options)
	config := Config{InstallationID: nativeDeploymentInstallation, ProfileDigest: bao.ProfileDigest, Endpoint: bao.Endpoint}
	key := ProjectionKey{InstallationID: nativeDeploymentInstallation, ProfileDigest: bao.ProfileDigest, SubjectID: "service_account:" + options.ServiceAccountID}
	desired := Desired{Key: key, EntityID: bao.EntityID, Rules: []vaultgrant.ACLProfile{{Path: options.DataPath, Capability: "read"}}}
	expected, ok := compileProjection(desired, bao.Endpoint.KVMount)
	if !ok {
		t.Fatal("cannot compile the exact native Deployment projection")
	}
	bao.InstallPolicy(PolicyName(key), `{"path":{}}`)
	profile := nativeOpenBaoFixtureProfile(bao.Profile)
	newNative := func(metadata, profileRead string) *VaultMetadataClient {
		t.Helper()
		client, err := NewVaultMetadataClient(VaultMetadataConfig{
			Endpoint: bao.Endpoint, RootCAs: bao.Roots(), Token: metadata, ProfileReadToken: profileRead,
			Timeout: vaultkv.MaxOperationTime, InstallationID: nativeDeploymentInstallation, ProfileDigest: bao.ProfileDigest,
			OpenBao: &profile, SubjectEntityIDs: map[string]string{key.SubjectID: bao.EntityID},
		})
		if err != nil {
			t.Fatal("cannot configure native Deployment projection client")
		}
		t.Cleanup(client.Close)
		return client
	}

	database, observer, writerDB, readerDB := projectionJournalFixture(t)
	// This test observes the physical journal and local WAL boundaries. The
	// confirmation authority is the controlled test fixture.
	wal := &journalTestWAL{}
	wal.generation.Store(1)
	if _, _, err := wal.publishReaderGrants(t.Context(), observer); err != nil {
		t.Fatal(err)
	}
	writerJournal, err := OpenPostgresJournal(t.Context(), writerDB, wal)
	if err != nil {
		t.Fatal("cannot open the PostgreSQL projection writer", err)
	}
	t.Cleanup(writerJournal.Close)
	readerJournal, err := OpenPostgresReader(t.Context(), readerDB, wal)
	if err != nil {
		t.Fatal("cannot open the independent PostgreSQL projection reader", err)
	}
	t.Cleanup(readerJournal.Close)
	var applied Revision
	bao.WithWriterCredentials(func(metadataWriter, profileRead string) {
		owner, err := NewReconciler(config, writerJournal, newNative(metadataWriter, profileRead), nativeDeploymentDesired{desired})
		if err != nil {
			t.Fatal("cannot configure the native Deployment projection reconciler", err)
		}
		applied, err = owner.Reconcile(t.Context(), key)
		if err != nil || applied != (Revision{Number: 1, Digest: expected.digest}) {
			t.Fatal("reconciler did not publish the exact native Deployment projection", err)
		}
	})
	var reader *Reader
	var measured Revision
	bao.WithReaderCredentials(func(metadata, profileRead string) {
		reader, err = NewReader(config, readerJournal, newNative(metadata, profileRead))
		if err != nil {
			t.Fatal("cannot configure the native Deployment projection reader", err)
		}
		measured, err = reader.ReadVerified(t.Context(), key, desired.Rules)
		if err != nil || measured != applied {
			t.Fatal("independent reader did not measure the exact applied profile and ACL", err)
		}
	})
	return nativeDeploymentProjection{bao: bao, journal: readerJournal, reader: reader, database: database, wal: wal, key: key, measured: measured,
		clusterID: nativeProjectionJoinClusterID(t, bao)}
}

func (fixture nativeDeploymentProjection) verifyCurrent(t *testing.T) {
	t.Helper()
	if nativeProjectionJoinClusterID(t, fixture.bao) != fixture.clusterID {
		t.Fatal("native OpenBao instance changed during the Deployment join")
	}
	if current, err := fixture.journal.ReadApplied(t.Context(), fixture.key); err != nil || current != fixture.measured {
		t.Fatal("PostgreSQL projection changed during the Deployment join", err)
	}
}

type nativeDeploymentDesired struct{ value Desired }

func (s nativeDeploymentDesired) ReadDesired(ctx context.Context, key ProjectionKey) (Desired, error) {
	if ctx.Err() != nil || key != s.value.Key {
		return Desired{}, ErrProjectionUnavailable
	}
	return s.value, nil
}

func nativeProjectionJoinExecutable(t *testing.T) string {
	t.Helper()
	path := os.Getenv("IORI_D6_NATIVE_JOIN_EXEC")
	if path == "" {
		t.Skip("requires the pinned native Deployment join executable")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("native Deployment join executable path must be absolute")
	}
	raw, err := trustedfile.Read(path, 2<<20, false)
	if err != nil || len(raw) == 0 {
		t.Fatal("cannot read the pinned native Deployment join executable")
	}
	digest := sha256.Sum256(raw)
	if os.Getenv("IORI_D6_NATIVE_JOIN_EXEC_SHA256") != hex.EncodeToString(digest[:]) {
		t.Fatal("native Deployment join executable digest does not match its pin")
	}
	return path
}

func runNativeProjectionJoin(t *testing.T, executable string, bao *testopenbao.Fixture, measured Revision) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, executable)
	command.Env = append(command.Environ(),
		"IORI_D6_NATIVE_PROJECTION_ACL_DIGEST="+measured.Digest,
		"IORI_D6_NATIVE_PROJECTION_PROFILE_DIGEST="+bao.ProfileDigest,
		"IORI_D6_NATIVE_PROJECTION_VAULT_ORIGIN="+bao.Endpoint.Origin,
		"IORI_D6_NATIVE_PROJECTION_CA_FILE="+bao.CAFile,
		"IORI_D6_NATIVE_PROJECTION_APPLIED_REVISION="+strconv.FormatInt(measured.Number, 10),
	)
	// The wrapper owns its evidence output. Never relay raw subprocess output.
	if err := command.Run(); err != nil {
		t.Fatal("native Deployment and PostgreSQL Plan join failed", err)
	}
}

func nativeProjectionJoinClusterID(t *testing.T, bao *testopenbao.Fixture) string {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: bao.Roots(), MinVersion: tls.VersionTLS13}, DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, bao.Endpoint.Origin+"/v1/sys/health", nil)
	if err != nil {
		t.Fatal("cannot check the exact native OpenBao instance")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("native OpenBao instance is unavailable")
	}
	defer response.Body.Close()
	var health struct {
		ClusterID string `json:"cluster_id"`
		Version   string `json:"version"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&health) != nil ||
		health.ClusterID == "" || health.Version != "2.7.3" {
		t.Fatal("cannot attest the native OpenBao instance")
	}
	return health.ClusterID
}
