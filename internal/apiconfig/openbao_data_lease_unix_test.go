//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

func TestOpenBaoDataLeaseMutualTLSAndSeparateCallerProfiles(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	const dataURI = "spiffe://database.example/data-broker"
	dataCA, dataCAKey := writeTLSFiles(t, protectedFixtureDir(t))
	broker := effectTestCertificate(t, a.dir, dataCA, dataCAKey, "data-broker", dataURI, x509.ExtKeyUsageClientAuth, 4)
	foreign := effectTestCertificate(t, a.dir, dataCA, dataCAKey, "foreign-broker", dataURI, x509.ExtKeyUsageClientAuth, 5)
	workload := effectTestCertificate(t, a.dir, a.ca, a.caKey, "workload-binding", "spiffe://database.example/workload-binding", x509.ExtKeyUsageClientAuth, 6)
	makePeer := func(cert MTLS, role referencemeta.DatabaseOwnerRole) referencemeta.DatabaseOwnerPeer {
		leaf := scopedOwnerTestLeaf(t, cert)
		return referencemeta.DatabaseOwnerPeer{Role: role, URI: leaf.URIs[0].String(), SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	}
	metadataPeer := makePeer(a.client, referencemeta.DatabaseDeclarationRole)
	workloadPeer := makePeer(workload, referencemeta.DatabaseDeclarationRole)
	bindingPeers := []referencemeta.DatabaseOwnerPeer{metadataPeer, workloadPeer}
	dataPeer := makePeer(broker, referencemeta.DatabaseVerifierRole)
	config := ControllerListener{Address: "127.0.0.1:8443", CertificateFile: a.serving.CertificateFile,
		KeyFile: a.serving.KeyFile, ClientCAFile: a.ca}
	serverConfig, err := openBaoBindingLeaseListener(config, append(bindingPeers, dataPeer), dataCA, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	scope, access, request := dataLeaseTestRequest(t)
	var registryCalls, lookupCalls, signCalls, metadataCalls atomic.Int32
	registry := dataLeaseTestRegistry{
		resolve: func(ctx context.Context, got dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
			lookupCalls.Add(1)
			if got != access || ctx.Err() != nil {
				t.Error("registry did not receive the exact active lookup request")
				return dborderowner.OpenBaoDatabaseDataIssuerEnrollment{}, dborderowner.ErrInvalid
			}
			return request.Pin.Enrollment, nil
		},
		sign: func(_ context.Context, got dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
			signCalls.Add(1)
			if got != request {
				t.Error("registry did not receive the exact challenged request")
				return dborderowner.OpenBaoDatabaseDataSignedFenceLease{}, dborderowner.ErrInvalid
			}
			lease := dborderowner.OpenBaoDatabaseDataFenceLease{Request: got, IssuedAt: time.Now().UTC()}
			lease.ValidUntil = lease.IssuedAt.Add(15 * time.Second)
			return dataLeaseTestSigned(lease, a.signing)
		},
	}
	dataHandler := openBaoDataLeaseHandler(scope.InstallationID, dataPeer, time.Second, func(got dborderowner.Scope) (databaseDataLeaseRegistry, error) {
		registryCalls.Add(1)
		if got != scope {
			return nil, dborderowner.ErrDenied
		}
		return registry, nil
	})
	metadataHandler := openBaoBindingLeaseHandler(scope.InstallationID, bindingPeers, time.Second,
		func(_ context.Context, request dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
			metadataCalls.Add(1)
			return dborderowner.OpenBaoBindingSignedFenceLease{Lease: dborderowner.OpenBaoBindingFenceLease{Request: request}}, nil
		})
	routes := openBaoBindingLeaseRoutes(metadataHandler, dataHandler)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("private lookup escaped its credential-free TLS 1.3 exchange")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		routes.ServeHTTP(w, r)
	}))
	server.TLS = serverConfig.TLSConfig
	server.Config.ErrorLog = serverConfig.ErrorLog
	server.StartTLS()
	t.Cleanup(server.Close)

	cfg := dataLeaseTestClientConfig(t, a, broker, server.URL, a.signing.Public().(ed25519.PublicKey))
	client, err := OpenDatabaseDataLeaseClient(cfg, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := client.ResolveEnrollment(t.Context(), access)
	if err != nil || entry != request.Pin.Enrollment {
		t.Fatalf("active lookup failed: %v", err)
	}
	signed, err := client.ReadLease(t.Context(), request)
	if err != nil || signed.Lease.Request != request || len(signed.Signature) != ed25519.SignatureSize {
		t.Fatalf("challenged lease failed: %v", err)
	}
	foreignScope := scope
	foreignScope.Address.EnvironmentID = "ien-00000000000000002"
	foreignRequest := request
	foreignRequest.Pin.Scope = foreignScope
	foreignRequest.Pin.Vault.Namespace = databaseDataLeaseNamespace(foreignScope)
	if _, err := client.ReadLease(t.Context(), foreignRequest); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("scoped client sent a foreign Environment")
	}
	foreignCfg := cfg
	foreignCfg.ClientCertificateFile, foreignCfg.ClientKeyFile = foreign.CertificateFile, foreign.KeyFile
	foreignClient, err := OpenDatabaseDataLeaseClient(foreignCfg, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreignClient.ResolveEnrollment(t.Context(), access); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("TLS accepted another certificate with the enrolled URI")
	}

	metadataRequest := a.request
	metadataRequest.Enrollment.Enrollment.Read.Scope.InstallationID = scope.InstallationID
	metadataPayload := dataLeaseTestJSON(t, metadataRequest)
	lookupRequest := databaseDataEnrollmentRequest{Challenge: [sha256.Size]byte{3}, Access: access}
	lookupPayload := dataLeaseTestJSON(t, lookupRequest)
	leasePayload := dataLeaseTestJSON(t, request)
	for _, test := range []struct {
		name    string
		cert    MTLS
		path    string
		payload []byte
		status  int
	}{
		{"metadata allowed", a.client, DatabaseReferenceLeasePath, metadataPayload, http.StatusOK},
		{"metadata cannot lookup", a.client, DatabaseDataEnrollmentPath, lookupPayload, http.StatusForbidden},
		{"metadata cannot sign data", a.client, DatabaseDataLeasePath, leasePayload, http.StatusForbidden},
		{"workload binding allowed", workload, DatabaseReferenceLeasePath, metadataPayload, http.StatusOK},
		{"workload binding cannot lookup", workload, DatabaseDataEnrollmentPath, lookupPayload, http.StatusForbidden},
		{"workload binding cannot sign data", workload, DatabaseDataLeasePath, leasePayload, http.StatusForbidden},
		{"data cannot sign metadata", broker, DatabaseReferenceLeasePath, metadataPayload, http.StatusForbidden},
		{"data lookup must be canonical", broker, DatabaseDataEnrollmentPath, append(lookupPayload, '\n'), http.StatusBadRequest},
		{"data lease must be canonical", broker, DatabaseDataLeasePath, append(leasePayload, '\n'), http.StatusBadRequest},
		{"data must use exact path", broker, DatabaseDataEnrollmentPath + ":other", lookupPayload, http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := dataLeaseTestTransport(t, a, test.cert, server.URL, test.path)
			_, status, err := client.PostStatus(t.Context(), test.payload)
			if err != nil || status != test.status {
				t.Fatalf("status %d, expected %d, error %v", status, test.status, err)
			}
		})
	}
	if registryCalls.Load() != 2 || lookupCalls.Load() != 1 || signCalls.Load() != 1 || metadataCalls.Load() != 2 {
		t.Fatal("a rejected request reached an authority callback")
	}
}

func TestOpenBaoDataLeaseClientRejectsUnboundReplies(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	scope, access, request := dataLeaseTestRequest(t)
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mode atomic.Int32
	server := a.serve(t, a.serving, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.RequestURI() == DatabaseDataEnrollmentPath {
			var lookup databaseDataEnrollmentRequest
			if err := json.NewDecoder(r.Body).Decode(&lookup); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reply := databaseDataEnrollmentReply{Challenge: lookup.Challenge, Enrollment: request.Pin.Enrollment}
			switch mode.Load() {
			case 1:
				reply.Challenge[0] ^= 1
			case 2:
				reply.Enrollment.Enrollment.MountAccessor = "kv_other"
			case 3:
				reply.Enrollment.PolicyExpiresAt = time.Now().UTC().Add(-time.Second)
			}
			body, _ := json.Marshal(reply)
			_, _ = w.Write(body)
			return
		}
		lease := dborderowner.OpenBaoDatabaseDataFenceLease{Request: request, IssuedAt: time.Now().UTC()}
		lease.ValidUntil = lease.IssuedAt.Add(15 * time.Second)
		key := a.signing
		switch mode.Load() {
		case 1:
			lease.Request.Challenge[0] ^= 1
		case 2:
			lease.Request.Pin.Path += "-other"
		case 3:
			lease.IssuedAt = lease.IssuedAt.Add(-time.Second)
		case 4:
			lease.ValidUntil = request.Pin.Enrollment.PolicyExpiresAt.Add(time.Second)
		case 5:
			key = wrongKey
		}
		signed, err := dataLeaseTestSigned(lease, key)
		if err != nil {
			t.Error("could not sign fixture lease")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, _ := json.Marshal(signed)
		if mode.Load() == 6 {
			body = append(body, '\n')
		}
		_, _ = w.Write(body)
	})
	cfg := dataLeaseTestClientConfig(t, a, a.client, server.URL, a.signing.Public().(ed25519.PublicKey))
	client, err := OpenDatabaseDataLeaseClient(cfg, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i := int32(1); i <= 6; i++ {
		mode.Store(i)
		if signed, err := client.ReadLease(t.Context(), request); !errors.Is(err, dborderowner.ErrUnavailable) || len(signed.Signature) != 0 {
			t.Fatalf("unbound lease response %d accepted", i)
		}
		if i <= 3 {
			if entry, err := client.ResolveEnrollment(t.Context(), access); !errors.Is(err, dborderowner.ErrUnavailable) || entry.SourceID != "" {
				t.Fatalf("unbound lookup response %d accepted", i)
			}
		}
	}

	other := effectTestCertificate(t, a.dir, a.ca, a.caKey, "substitute-server", a.peerURI, x509.ExtKeyUsageServerAuth, 4)
	var calls atomic.Int32
	substitute := a.serve(t, other, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	cfg.Origin = substitute.URL
	client, err = OpenDatabaseDataLeaseClient(cfg, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResolveEnrollment(t.Context(), access); !errors.Is(err, dborderowner.ErrUnavailable) || calls.Load() != 0 {
		t.Fatal("substituted server saw the lookup")
	}
}

type dataLeaseTestRegistry struct {
	resolve func(context.Context, dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error)
	sign    func(context.Context, dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error)
}

func (r dataLeaseTestRegistry) ResolveEnrollment(ctx context.Context, access dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
	return r.resolve(ctx, access)
}

func (r dataLeaseTestRegistry) Sign(ctx context.Context, request dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
	return r.sign(ctx, request)
}

func dataLeaseTestRequest(t *testing.T) (dborderowner.Scope, dborderowner.OpenBaoDatabaseDataAccess, dborderowner.OpenBaoDatabaseDataFenceRequest) {
	t.Helper()
	scope := metadataDispatchScope("acc00000000000000001")
	s := metadataDispatchWorkload(scope).Query.Scope
	vault := metadataDispatchVault()
	vault.Namespace = databaseDataLeaseNamespace(scope)
	source := databaseidentity.SourceID(s.InstallationID, s.AccountID, s.ProjectID, s.ApplicationID, s.EnvironmentID, "primary")
	enrollment := databaseidentity.OpenBaoEnrollment{Generation: "71a322cb-c06f-4684-bd3d-f2c65a809019", NamespaceID: "fixture", MountAccessor: "kv_fixture"}
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(enrollment.Generation, source)
	if err != nil {
		t.Fatal(err)
	}
	access := dborderowner.OpenBaoDatabaseDataAccess{Scope: s, Vault: vault, Path: "database/data/publications/" + source,
		Version: "1", Selector: referencemeta.DatabaseWorkloadSelector{SourceID: source}, Enrollment: enrollment,
		EvidenceExpiresAt: time.Now().UTC().Add(time.Minute)}
	request := dborderowner.OpenBaoDatabaseDataFenceRequest{Challenge: [sha256.Size]byte{1}, Pin: dborderowner.OpenBaoDatabaseDataFencePin{
		Scope: scope, Vault: vault, Path: access.Path, Role: role, ServerSPKISHA256: [sha256.Size]byte{2},
		Enrollment: dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: source, Enrollment: enrollment, AuthMountAccessor: "auth_cert_fixture",
			EntityID: "a674eec3-122f-44e9-8577-dbab573a45e7.fixture", AliasID: "d6033158-548a-43a2-97ae-8fca6df5d51e.fixture",
			CertificateSHA256: [sha256.Size]byte{3}, PolicyExpiresAt: time.Now().UTC().Add(20 * time.Second), TokenTTL: 5 * time.Second},
	}}
	return scope, access, request
}

func dataLeaseTestClientConfig(t *testing.T, a databaseReferenceTestAuthority, caller MTLS, origin string,
	key ed25519.PublicKey,
) DatabaseDataLeaseClientConfig {
	t.Helper()
	transport := a.config(origin)
	keyFile := writeFile(t, a.dir, "data-lease-key", []byte(base64.RawURLEncoding.EncodeToString(key)), 0644)
	return DatabaseDataLeaseClientConfig{Origin: origin, PeerURI: transport.PeerURI, PeerSPKISHA256: transport.PeerSPKISHA256,
		ServingCertificateFile: transport.ServingCertificateFile, ClientCertificateFile: caller.CertificateFile,
		ClientKeyFile: caller.KeyFile, LeasePublicKeyFile: keyFile}
}

func dataLeaseTestTransport(t *testing.T, a databaseReferenceTestAuthority, caller MTLS, origin, path string) *ownerhttp.Client {
	t.Helper()
	pair, err := loadKeyPair(caller.CertificateFile, caller.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(scopedOwnerTestLeaf(t, a.serving))
	client, err := ownerhttp.New(ownerhttp.Config{Origin: origin, Path: path, PeerURI: a.peerURI, RootCAs: roots,
		ClientCertificate: pair, MinTLSVersion: tls.VersionTLS13, Timeout: time.Second,
		RequestLimit: databaseDataLeaseLimit, ResponseLimit: databaseDataLeaseLimit})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func dataLeaseTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func dataLeaseTestSigned(lease dborderowner.OpenBaoDatabaseDataFenceLease, key ed25519.PrivateKey) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
	body, err := dborderowner.OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil {
		return dborderowner.OpenBaoDatabaseDataSignedFenceLease{}, err
	}
	return dborderowner.OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(key, body)}, nil
}
