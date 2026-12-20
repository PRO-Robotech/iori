// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestCNPGMigrationStageNativeOpenBaoRoundTrip(t *testing.T) {
	t.Setenv("IORI_NATIVE_JOBS", "true")
	t.Setenv(ioriCertificateProfileEnv, ioriDatabaseCertificateProfile)
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t)
	writeRole, err := PlanCNPGMigrationStageIssuer()
	if err != nil {
		t.Fatal(err)
	}
	readRole, err := PlanCNPGMigrationStageReader()
	if err != nil {
		t.Fatal(err)
	}
	platformRoles := map[string]DatabaseEnrollmentKubernetesRole{http.MethodGet: readRole, http.MethodPost: writeRole}
	projected := make(map[string]databaseDataProbeReviewCredential, len(platformRoles))
	for _, role := range platformRoles {
		projected[role.Audience] = databaseDataProbeReviewCredential{jwt: databaseEnrollmentFixtureJWT(t, role.Audience),
			role: cnpgMigrationStageActor(role.Name), uid: fixtureControllerUID}
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "migration.test.kubernetes")
	var reviews atomic.Int64
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(projected, reviewer, &reviews))
	defer kube.Close()
	kubeCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	kubeConfig := map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(kubeCA), "token_reviewer_jwt": reviewer,
		"disable_local_ca_jwt": true, "disable_iss_validation": true,
	}
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(t.Context(), root, kubeConfig); err != nil {
		t.Fatal(err)
	}
	if err := bao.configureCNPGMigrationStage(t.Context(), root, kubeConfig); err != nil {
		t.Fatalf("exact installation did not survive readback: %v", err)
	}
	response, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	pin := sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid isolated OpenBao root")
	}

	record := cnpgMigrationNativeLease(t)
	vault := vaultkv.Endpoint{Origin: bao.origin, Namespace: CNPGMigrationStageVaultNamespace,
		KVMount: dbordereffect.CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth}
	var calls []string
	walAvailable := true
	issuer, err := dbordereffect.NewCNPGMigrationStageIssuer(dbordereffect.CNPGMigrationStageIssuerConfig{
		InstallationID: record.Request.Job.InstallationID, Vault: vault, RootCAs: roots,
		ServerSPKISHA256: pin, Timeout: 2 * time.Second,
		ReadLease: func(_ context.Context, request dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
			if !walAvailable {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
			}
			if request != record.Request {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
			}
			return record, nil
		},
		Credentials: func(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim, method, path string) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			name, _, err := dbordereffect.CNPGMigrationStagePolicy(claim)
			if err != nil || !migrationStageControlPath(name, method, path) {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			calls = append(calls, method+" "+path)
			projection := projected[platformRoles[method].Audience]
			token, expires, err := bao.loginDatabaseEnrollmentService(ctx, cnpgMigrationStageAuthPrefix, projection.jwt, projection.uid, projection.role, 0)
			if err != nil || token == root {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrUnavailable
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Path: path,
				Namespace: claim.Namespace, ExpiresAt: expires}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer issuer.Close()
	stageConfig := dbordereffect.CNPGMigrationOpenBaoStageConfig{
		Vault: vault, RootCAs: roots, ServerSPKISHA256: pin, Timeout: 2 * time.Second, Issue: issuer.Issue,
	}
	stage, err := dbordereffect.NewCNPGMigrationOpenBaoStage(stageConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	readActions := 0
	stageConfig.Issue = func(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim) (dbordereffect.CNPGMigrationStageGrant, error) {
		if claim.Action != dbordereffect.CNPGMigrationStageRead {
			t.Fatal("holder attempted to create or change a staged password")
		}
		readActions++
		return issuer.Issue(ctx, claim)
	}
	readPassword, closeRead, err := dbordereffect.OpenCNPGMigrationStagedPasswordReader(stageConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer closeRead()
	reserved := record
	if missing, err := readPassword(t.Context(), reserved); !errors.Is(err, dborderowner.ErrNotFound) || missing != nil || readActions != 1 {
		t.Fatal("holder tried to recover a missing stage by writing", err)
	}
	password, err := stage.Stage(t.Context(), reserved)
	defer clear(password)
	if err != nil || len(password) != 43 {
		t.Fatalf("pinned OpenBao 2.7.3 did not stage the password: %v (%v)", err, calls)
	}
	retry, err := stage.Stage(t.Context(), reserved)
	defer clear(retry)
	if err != nil || !bytes.Equal(password, retry) {
		t.Fatalf("exact retry did not recover the staged password: %v (%v)", err, calls)
	}
	value, err := readPassword(t.Context(), reserved)
	defer clear(value)
	if err != nil || !bytes.Equal(password, value) || readActions != 2 {
		t.Fatalf("holder could not read the exact staged password: %v", err)
	}
	before := len(calls)
	walAvailable = false
	if value, err := stage.Stage(t.Context(), reserved); !errors.Is(err, dborderowner.ErrUnavailable) || value != nil {
		t.Fatal("staged material remained available without a WAL confirmation", err)
	}
	walAvailable = true
	staleJob, stalePod := reserved, reserved
	staleJob.Request.Key.JobUID, stalePod.Request.Key.PodUID = uuid.NewString(), uuid.NewString()
	for _, candidate := range []dbordereffect.CNPGMigrationLeaseRecord{staleJob, stalePod} {
		if value, err := stage.Stage(t.Context(), candidate); !errors.Is(err, dborderowner.ErrDenied) || value != nil {
			t.Fatal("a replaced Job or Pod retained the original stage grant", err)
		}
	}
	if len(calls) != before {
		t.Fatal("an unconfirmed or replaced lease reached native credential issuance")
	}
	record.Phase, record.Version = dbordereffect.CNPGMigrationClosing, record.Version+1
	for range 2 {
		if err := stage.Destroy(t.Context(), record); err != nil {
			t.Fatalf("pinned OpenBao 2.7.3 did not confirm a destroyed version: %v (%v)", err, calls)
		}
	}
	if value, err := stage.Stage(t.Context(), reserved); !errors.Is(err, dborderowner.ErrDenied) || value != nil {
		t.Fatalf("released control lease remained usable: %v", err)
	}
	if reviews.Load() != int64(len(calls)) || len(calls) == 0 {
		t.Fatal("native platform token was issued without its dedicated TokenReview")
	}
}

func cnpgMigrationNativeLease(t *testing.T) dbordereffect.CNPGMigrationLeaseRecord {
	t.Helper()
	a := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	scope := dborderowner.Scope{InstallationID: "migration-fixture", Address: a}
	digest := "sha256:" + strings.Repeat("a", 64)
	now := time.Now().UTC().Truncate(time.Second)
	target := dbordereffect.CNPGMigrationTarget{Database: dbordereffect.CNPGMigrationDatabase{
		Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "postgres"},
			AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Namespace:         dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "cluster", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString()},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "postgres"),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Second)), SourceRevision: "1", SourceDigest: digest, ProviderPlanDigest: digest,
	}}
	target.Database.Resources = dborderowner.Resources{ClusterID: target.Database.Namespace.ClusterID, NamespaceUID: target.Database.Namespace.NamespaceUID,
		DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()}
	a.EnvironmentID = "ien-00000000000000002"
	target.Job = dbordereffect.CNPGMigrationJob{
		Key: jobledger.Key{InstallationID: scope.InstallationID, Address: a, ComponentID: "migrate", RunKey: "migration-1"},
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, OwnerID: "owner", TargetID: "target", Address: a},
			ControllerID: "controller", Open: true, Pair: jobledger.Pair{Generation: 1, Revision: 1, TargetsDigest: digest}},
		SpecDigest: digest, DefinitionDigest: digest, ImageDigest: digest,
	}
	approval := dbordereffect.CNPGMigrationApproval{Target: target, SubjectID: "user:usr00000000000000001", DecisionID: uuid.NewString(),
		IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(pub,
		func(_ context.Context, _ string, _ jobledger.Key, _ dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
			if version != target.Database.RegisteredVersion {
				t.Fatal("unverified registration version reached the lease")
			}
			observed := time.Now()
			return dbordereffect.CNPGMigrationState{Target: target, ServerLeafDERSHA256: digest,
				ObservedAt: observed, FreshUntil: observed.Add(time.Second), ValidUntil: approval.ExpiresAt}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	message, err := dbordereffect.CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := verifier.Verify(t.Context(), approval, ed25519.Sign(key, message))
	if err != nil {
		t.Fatal(err)
	}
	return dbordereffect.CNPGMigrationLeaseRecord{Phase: dbordereffect.CNPGMigrationReserved, Version: 1,
		Request: dbordereffect.CNPGMigrationLeaseRequest{Key: dbordereffect.CNPGMigrationLeaseKey{Database: target.Database,
			DecisionID: approval.DecisionID, ApprovalDigest: plan.Digest(), LeaseDigest: digest, JobUID: uuid.NewString(), PodUID: uuid.NewString(),
			Login: plan.Login()}, Job: target.Job.Key, ExpiresAt: approval.ExpiresAt}}
}
