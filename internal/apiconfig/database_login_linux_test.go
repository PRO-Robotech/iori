//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestDatabaseLoginThroughInfrastructureController(t *testing.T) {
	s := workloadFactFixture().Scope
	access, pin := databaseLoginTestAccess(t, s)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const token = "fixture.database-login-token"
	var calls atomic.Int32
	challenges := make(chan [32]byte, 1)
	controller := &infrastructureReconciler{database: &databaseLoginController{
		scope: s, component: access.Scope.ComponentID,
		login: func(ctx context.Context, q databaseLoginRequest) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
			var none dborderowner.OpenBaoDatabaseDataLoginResult
			if calls.Add(1) != 1 {
				t.Error("a rejected exchange reached the controller login")
				return none, dborderowner.ErrDenied
			}
			now := time.Now()
			lease := q.Signed.Lease
			challenge := lease.Request.Challenge
			body, err := dborderowner.OpenBaoDatabaseDataFenceProofBody(lease)
			if ctx.Err() != nil || q.Access != access || lease.Request.Pin != pin || challenge == ([32]byte{}) ||
				!now.Before(q.Deadline) || q.Deadline.After(now.Add(3*time.Second)) || q.Deadline.After(q.Access.EvidenceExpiresAt) ||
				!lease.ValidUntil.Equal(lease.IssuedAt.Add(10*time.Second)) || err != nil || !ed25519.Verify(public, body, q.Signed.Signature) {
				t.Error("controller did not receive the exact challenged lease and bounded deadline")
				return none, dborderowner.ErrDenied
			}
			challenges <- challenge
			expires := now.Add(750 * time.Millisecond).UTC()
			if !expires.Before(q.Deadline) {
				expires = q.Deadline.Add(-time.Millisecond)
			}
			return dborderowner.OpenBaoDatabaseDataLoginResult{Token: token, ExpiresAt: expires}, nil
		},
	}}
	tasks := startInfrastructureAPI(t, controller.reconcile)
	makeClient := func(t *testing.T, component, caller string) *workloadObservationClient {
		return databaseLoginTestClient(t, &workloadObservationAPI{
			lifetime: t.Context(), scope: s, databaseComponent: component, tasks: tasks, slots: make(chan struct{}, 8),
		}, caller)
	}
	client := makeClient(t, access.Scope.ComponentID, apiruntime.WorkloadObservationCaller)
	sign := func(challenge [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
		now := time.Now().UTC()
		return dataLeaseTestSigned(dborderowner.OpenBaoDatabaseDataFenceLease{
			Request:  dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: pin, Challenge: challenge},
			IssuedAt: now, ValidUntil: now.Add(10 * time.Second),
		}, private)
	}
	var signed dborderowner.OpenBaoDatabaseDataSignedFenceLease
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	got, err := client.loginDatabase(ctx, access, pin, func(_ context.Context, challenge [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
		lease, err := sign(challenge)
		signed = lease
		return lease, err
	})
	if err != nil || got.Token != token || !time.Now().Before(got.ExpiresAt) || !got.ExpiresAt.Before(deadline) || calls.Load() != 1 {
		t.Fatalf("database login through the infrastructure controller failed: %v", err)
	}
	select {
	case challenge := <-challenges:
		if challenge != signed.Lease.Request.Challenge {
			t.Fatal("the signed server challenge changed before controller login")
		}
	default:
		t.Fatal("no challenge reached the controller")
	}

	t.Run("old lease cannot answer a new challenge", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		var fresh [32]byte
		got, err := client.loginDatabase(ctx, access, pin, func(_ context.Context, challenge [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
			fresh = challenge
			return signed, nil
		})
		if fresh == ([32]byte{}) || fresh == signed.Lease.Request.Challenge ||
			err == nil || got != (dborderowner.OpenBaoDatabaseDataLoginResult{}) || calls.Load() != 1 {
			t.Fatalf("a replay reached controller login or returned a credential: %v", err)
		}
	})

	t.Run("server rejects a replayed lease", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		intent := dataLeaseTestJSON(t, databaseLoginIntent{Version: 1, Data: &databaseDataIntent{Access: access, Pin: pin}, Deadline: deadline.UTC()})
		replayed := dataLeaseTestJSON(t, databaseLoginProof{Challenge: signed.Lease.Request.Challenge, IssuedAt: signed.Lease.IssuedAt, ValidUntil: signed.Lease.ValidUntil, Signature: signed.Signature})
		var fresh [32]byte
		err := client.exchangeLogin(ctx, intent, func(line []byte) ([]byte, error) {
			var challenge databaseLoginChallenge
			if fresh != ([32]byte{}) || json.Unmarshal(line, &challenge) != nil || challenge.Challenge == ([32]byte{}) {
				t.Error("server returned a reply after receiving a replayed lease")
				return nil, dborderowner.ErrDenied
			}
			fresh = challenge.Challenge
			return replayed, nil
		})
		if fresh == ([32]byte{}) || fresh == signed.Lease.Request.Challenge || err == nil || calls.Load() != 1 {
			t.Fatalf("server accepted a replayed lease for a new challenge: %v", err)
		}
	})

	for _, tc := range []struct {
		name, component, caller string
	}{
		{"wrong client identity", access.Scope.ComponentID, installationControllerProxyURI},
		{"database profile disabled", "", apiruntime.WorkloadObservationCaller},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rejected := makeClient(t, tc.component, tc.caller)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			got, err := rejected.loginDatabase(ctx, access, pin, func(_ context.Context, challenge [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
				t.Error("an unauthorized client received a challenge")
				return sign(challenge)
			})
			if err == nil || got != (dborderowner.OpenBaoDatabaseDataLoginResult{}) || calls.Load() != 1 {
				t.Fatalf("rejected client reached controller login or returned a credential: %v", err)
			}
		})
	}

	t.Run("cancel after challenge", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		challenged := false
		got, err := client.loginDatabase(ctx, access, pin, func(_ context.Context, challenge [32]byte) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
			challenged = challenge != ([32]byte{})
			lease, err := sign(challenge)
			cancel()
			return lease, err
		})
		if !challenged || err == nil || got != (dborderowner.OpenBaoDatabaseDataLoginResult{}) || calls.Load() != 1 {
			t.Fatalf("a canceled exchange reached controller login or returned a credential: %v", err)
		}
	})
}

func databaseLoginTestAccess(t *testing.T, installed workloadFactScope) (dborderowner.OpenBaoDatabaseDataAccess, dborderowner.OpenBaoDatabaseDataFencePin) {
	t.Helper()
	scope := metadataDispatchScope("acc00000000000000001")
	scope.InstallationID = installed.Installation
	workload := metadataDispatchWorkload(scope).Query.Scope
	workload.ClusterID = installed.Cluster
	vault := vaultkv.Endpoint{Origin: databaseLoginOrigin, AuthMode: vaultkv.AuthProtectedOAuth,
		KVMount: databaseLoginMount, Namespace: databaseDataLeaseNamespace(scope)}
	a := scope.Address
	source := databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "primary")
	enrollment := databaseidentity.OpenBaoEnrollment{Generation: "71a322cb-c06f-4684-bd3d-f2c65a809019", NamespaceID: "fixture", MountAccessor: "kv_fixture"}
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(enrollment.Generation, source)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	access := dborderowner.OpenBaoDatabaseDataAccess{
		AttemptID: "94c8f724-618d-4cfb-9351-53d56eba170e", Scope: workload,
		ServiceAccountID: "sva00000000000000007", ClientID: "soc00000000000000007",
		Selector: referencemeta.DatabaseWorkloadSelector{Slot: "DB_DSN", SourceID: source,
			Version: databaseidentity.RegisteredVersion(now), Key: "dsn"},
		BindingDigest: workload.ProfileDigest, Vault: vault, Path: databaseLoginMount + "/data/orders/" + source, Version: "1",
		Enrollment: enrollment, EvidenceExpiresAt: now.Add(30 * time.Second),
	}
	pin := dborderowner.OpenBaoDatabaseDataFencePin{
		Scope: scope, Vault: vault, Path: access.Path, Role: role, ServerSPKISHA256: [32]byte{1},
		Enrollment: dborderowner.OpenBaoDatabaseDataIssuerEnrollment{
			SourceID: source, Enrollment: enrollment, AuthMountAccessor: "auth_cert_fixture",
			EntityID: "a674eec3-122f-44e9-8577-dbab573a45e7.fixture", AliasID: "d6033158-548a-43a2-97ae-8fca6df5d51e.fixture",
			CertificateSHA256: [32]byte{2}, PolicyExpiresAt: now.Add(time.Minute), TokenTTL: time.Second,
		},
	}
	return access, pin
}

func databaseLoginTestClient(t *testing.T, api *workloadObservationAPI, caller string) *workloadObservationClient {
	t.Helper()
	client := infrastructureObservationTestClient(t, api, caller, apiruntime.DatabaseLoginPath)
	return &workloadObservationClient{scope: api.scope, timeout: 2 * time.Second, exchangeLogin: client.ExchangeLines}
}

func infrastructureObservationTestClient(t *testing.T, api *workloadObservationAPI, caller, path string) *ownerhttp.Client {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	files := effectTestCertificate(t, dir, ca, caKey, "database-login", cnpgKindWriterFenceServer, x509.ExtKeyUsageServerAuth, 1740)
	server, err := ownerListener(ControllerListener{Address: cnpgKindWriterFenceAddress, CertificateFile: files.CertificateFile,
		KeyFile: files.KeyFile, ClientCAFile: ca}, "database login", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
			t.Error("database login did not use authenticated HTTP/2 with TLS 1.3")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		api.ServeHTTP(w, r)
	})
	socket := effectTestListener(t)
	effectTestServe(t, server, socket)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: "https://" + socket.Addr().String(), PeerURI: cnpgKindWriterFenceServer, Path: path,
		RootCAs: roots, ClientCertificate: orderAdmissionTestClientPair(t, dir, ca, caKey, "database-caller", caller, 1741),
		RequireHTTP2: true, MinTLSVersion: tls.VersionTLS13, CancelDialWithRequest: true, Timeout: 2 * time.Second,
		RequestLimit: vaultProofRequestLimit, ResponseLimit: workloadResultLimit,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}
