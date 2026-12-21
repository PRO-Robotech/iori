// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestVaultProjectionAuthorityBindsProofEnrollment(t *testing.T) {
	installed := &WorkloadEnrollment{ClusterID: "cluster-a", VaultAudience: "urn:iori:vault:workload"}
	profileDigest := "sha256:" + strings.Repeat("a", 64)
	repository := &store.Store{}
	bindFailure := errors.New("proof enrollment binding failed")
	for _, tc := range []struct {
		name       string
		enrollment *WorkloadEnrollment
		bindErr    error
	}{
		{name: "installed", enrollment: installed},
		{name: "missing workload enrollment"},
		{name: "binding rejected", enrollment: installed, bindErr: bindFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener := &http.Server{Addr: ":11443", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
			calls := 0
			cfg := Config{
				WorkloadEnrollment: tc.enrollment,
				Registration:       RegistrationPolicy{ModelRevision: "1", ModelDigest: profileDigest},
				Vault: VaultConfig{
					Transport: vaultkv.Config{Endpoint: vaultkv.Endpoint{
						KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth,
					}},
					InstallationID: "iori-mvp", ProfileDigest: profileDigest,
					Protected: &ProtectedVaultConfig{
						Admission:      access.KanameConfig{Audience: "urn:iori:vault:actors"},
						ClientBindings: map[string]string{"portal": "vault-portal"},
					},
				},
				VaultProjectionAuthority: &VaultProjectionAuthorityConfig{
					Listener: listener,
					Handler: vaultgrant.ProjectionAuthorityHandlerConfig{
						CallerURIs: []string{WorkloadObservationCaller},
						Projects:   []vaultgrant.RoleProject{}, Timeout: time.Second,
					},
					Subjects: nativeSubjectChecker(func(context.Context, string, string, string) (bool, error) {
						t.Fatal("listener setup performed an IAM check")
						return false, nil
					}),
					BindProofEnrollment: func(reader vaultgrant.WorkloadEnrollmentReader, cluster, audience, digest string) error {
						calls++
						if reader != repository || cluster != installed.ClusterID || audience != installed.VaultAudience || digest != profileDigest {
							t.Fatal("proof enrollment was not bound to the serving Store and installed profile")
						}
						return tc.bindErr
					},
				},
			}
			server, err := cfg.openVaultProjectionAuthority(repository, &runtimeVault{t: t}, &service.Service{})
			if tc.enrollment == nil {
				if err == nil || server != nil || listener.Handler != nil || calls != 0 {
					t.Fatalf("listener without workload enrollment = %v, %v, binding calls %d", server, err, calls)
				}
				return
			}
			if calls != 1 {
				t.Fatalf("binding calls = %d, want 1", calls)
			}
			if tc.bindErr != nil {
				if !errors.Is(err, tc.bindErr) || server != nil || listener.Handler != nil {
					t.Fatalf("listener after rejected binding = %v, %v", server, err)
				}
				return
			}
			if err != nil || server != listener || listener.Handler == nil {
				t.Fatalf("listener = %v, %v", server, err)
			}
		})
	}
}

func TestWorkloadObservationRoutesIsolateObservationsFromProjectionAndCNPG(t *testing.T) {
	ca := newEnrollmentTestCertificate(t, nil, "", 1, nil)
	peer := func(uri string, serial int64) *tls.ConnectionState {
		cert := newEnrollmentTestCertificate(t, &ca, uri, serial, nil)
		return &tls.ConnectionState{
			Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert.Leaf},
			VerifiedChains: [][]*x509.Certificate{{cert.Leaf, ca.Leaf}},
		}
	}
	proxy := peer(WorkloadObservationCaller, 2)
	projector := peer("spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-api", 3)
	guard := peer(dbordereffect.CNPGKindWriterGuardReaderURI, 4)
	qualification := peer(dbordereffect.CNPGKindQualificationVerifierURI, 5)
	writer := peer(kindidentity.DatabaseWriterDirectoryClientURI, 6)
	verifiedOtherLeaf := *proxy
	verifiedOtherLeaf.VerifiedChains = projector.VerifiedChains
	unverifiedProxy := *proxy
	unverifiedProxy.VerifiedChains = nil
	incompleteProxy := *proxy
	incompleteProxy.HandshakeComplete = false
	oldTLSProxy := *proxy
	oldTLSProxy.Version = tls.VersionTLS12
	expiredLeaf := *proxy.PeerCertificates[0]
	expiredLeaf.NotAfter = time.Now().Add(-time.Minute)
	expiredProxy := *proxy
	expiredProxy.PeerCertificates = []*x509.Certificate{&expiredLeaf}
	expiredProxy.VerifiedChains = [][]*x509.Certificate{{&expiredLeaf, ca.Leaf}}

	mark := func(status int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	}
	projection := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case vaultgrant.ProjectionAuthorityPath, vaultgrant.WorkloadTargetPath:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cnpg := kindCNPGWriterFenceRoutes(projection, CNPGKindWriterFenceHandlers{
		Fence: mark(http.StatusOK), GuardState: mark(http.StatusCreated),
		CreateAudit: mark(http.StatusResetContent), QualificationCapture: mark(http.StatusPartialContent),
	})
	check := func(t *testing.T, path string, peer *tls.ConnectionState, disabled bool, want int) {
		t.Helper()
		observation := mark(http.StatusNoContent)
		if disabled {
			observation = nil
		}
		router := workloadObservationRoutes(cnpg, observation)
		request := httptest.NewRequest(http.MethodPost, path, nil)
		request.TLS = peer
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s returned HTTP %d, want %d", path, response.Code, want)
		}
	}
	for i, uri := range []string{DeliveryPlanCaller, DeliveryProfileCaller, DeliveryProjectionCaller, DeliveryScopedProfileCaller, DeliveryScopedGuardCaller} {
		reader := peer(uri, int64(40+i))
		check(t, DeliveryObservationPath, reader, false, http.StatusNoContent)
		check(t, DeliveryObservationPath, reader, true, http.StatusNotFound)
		check(t, DeliveryObservationPath+"?extra=1", reader, false, http.StatusNotFound)
		for _, path := range []string{WorkloadObservationPath, VaultProofPath, DatabaseLoginPath, vaultgrant.ProjectionAuthorityPath, dbordereffect.CNPGKindWriterFencePath} {
			check(t, path, reader, false, http.StatusForbidden)
		}
	}
	for _, state := range []*tls.ConnectionState{nil, proxy, guard, writer, qualification, projector} {
		check(t, DeliveryObservationPath, state, false, http.StatusForbidden)
	}
	for i, uri := range []string{ScopedVaultProofCaller, DeploymentVaultProofCaller} {
		reader := peer(uri, int64(60+i))
		check(t, VaultProofPath, reader, false, http.StatusNoContent)
		check(t, VaultProofPath, reader, true, http.StatusNotFound)
		check(t, VaultProofPath+"?extra=1", reader, false, http.StatusNotFound)
		for _, path := range []string{WorkloadObservationPath, DeliveryObservationPath, DatabaseLoginPath,
			vaultgrant.ProjectionAuthorityPath, vaultgrant.WorkloadTargetPath, dbordereffect.CNPGKindWriterFencePath, VaultProofPath + "/"} {
			check(t, path, reader, false, http.StatusForbidden)
		}
	}
	for _, route := range []struct {
		name, path, escapedPath string
	}{
		{name: "workload observation", path: WorkloadObservationPath,
			escapedPath: strings.Replace(WorkloadObservationPath, "observations", "%6fbservations", 1)},
		{name: "database login", path: DatabaseLoginPath,
			escapedPath: strings.Replace(DatabaseLoginPath, "login", "%6cogin", 1)},
		{name: "Vault projection proof", path: VaultProofPath,
			escapedPath: strings.Replace(VaultProofPath, "proof", "%70roof", 1)},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, path string
				peer       *tls.ConnectionState
				disabled   bool
				status     int
			}{
				{name: "exact verified proxy", path: route.path, peer: proxy, status: http.StatusNoContent},
				{name: "without TLS", path: route.path, status: http.StatusForbidden},
				{name: "unverified proxy", path: route.path, peer: &unverifiedProxy, status: http.StatusForbidden},
				{name: "verified chain for another leaf", path: route.path, peer: &verifiedOtherLeaf, status: http.StatusForbidden},
				{name: "incomplete handshake", path: route.path, peer: &incompleteProxy, status: http.StatusForbidden},
				{name: "TLS 1.2", path: route.path, peer: &oldTLSProxy, status: http.StatusForbidden},
				{name: "expired proxy", path: route.path, peer: &expiredProxy, status: http.StatusForbidden},
				{name: "projector", path: route.path, peer: projector, status: http.StatusForbidden},
				{name: "CNPG guard", path: route.path, peer: guard, status: http.StatusForbidden},
				{name: "CNPG qualifier", path: route.path, peer: qualification, status: http.StatusForbidden},
				{name: "database writer", path: route.path, peer: writer, status: http.StatusForbidden},
				{name: "trailing slash", path: route.path + "/", peer: proxy, status: http.StatusNotFound},
				{name: "extra segment", path: route.path + "/extra", peer: proxy, status: http.StatusNotFound},
				{name: "query string", path: route.path + "?extra=1", peer: proxy, status: http.StatusNotFound},
				{name: "escaped path", path: route.escapedPath, peer: proxy, status: http.StatusNotFound},
				{name: "disabled route", path: route.path, peer: proxy, disabled: true, status: http.StatusNotFound},
			} {
				t.Run(tc.name, func(t *testing.T) {
					check(t, tc.path, tc.peer, tc.disabled, tc.status)
				})
			}
		})
	}
	for _, tc := range []struct {
		name, path string
		peer       *tls.ConnectionState
		disabled   bool
		status     int
	}{
		{name: "standalone projection", path: vaultgrant.ProjectionAuthorityPath, peer: projector, disabled: true, status: http.StatusAccepted},
		{name: "existing proxy workload target", path: vaultgrant.WorkloadTargetPath, peer: proxy, status: http.StatusAccepted},
		{name: "CNPG guard state", path: dbordereffect.CNPGKindWriterGuardStatePath, peer: guard, status: http.StatusCreated},
		{name: "CNPG audit state", path: dbordereffect.CNPGKindCreateAuditStatePath, peer: guard, status: http.StatusResetContent},
		{name: "CNPG qualification state", path: dbordereffect.CNPGKindQualificationStatePath, peer: qualification, status: http.StatusPartialContent},
		{name: "CNPG guard fenced from projection", path: vaultgrant.ProjectionAuthorityPath, peer: guard, status: http.StatusNotFound},
		{name: "CNPG qualifier fenced from writer", path: dbordereffect.CNPGKindWriterFencePath, peer: qualification, status: http.StatusNotFound},
		{name: "CNPG writer fence", path: dbordereffect.CNPGKindWriterFencePath, peer: writer, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, tc.path, tc.peer, tc.disabled, tc.status)
		})
	}
}
