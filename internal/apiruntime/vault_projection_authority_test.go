// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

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
	for _, route := range []struct {
		name, path, escapedPath string
	}{
		{name: "workload observation", path: WorkloadObservationPath,
			escapedPath: strings.Replace(WorkloadObservationPath, "observations", "%6fbservations", 1)},
		{name: "database login", path: DatabaseLoginPath,
			escapedPath: strings.Replace(DatabaseLoginPath, "login", "%6cogin", 1)},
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
