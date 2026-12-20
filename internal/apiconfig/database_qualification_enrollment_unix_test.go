//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseScopeTargetKeepsTheExactAddress(t *testing.T) {
	fixture := newAssignmentDatabaseOwnerFixture(t)
	registry := dborderbridge.InstallationRegistry{ControllerID: "controller", HomeAccountID: "home"}
	var calls int
	reader := databaseScopeTarget(registry, fixture.scope, func(_ context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		calls++
		if scope != fixture.scope {
			t.Fatal("the scoped target changed the account, project, application or environment")
		}
		return &ioriv1.ControllerTarget{}, nil
	})
	if controller, home := reader.BoundController(); controller != registry.ControllerID || home != registry.HomeAccountID {
		t.Fatal("the scope did not retain its installed controller identity")
	}
	if _, err := reader.GetTarget(t.Context(), "different"); !errors.Is(err, dborderowner.ErrDenied) || calls != 0 {
		t.Fatalf("a different Environment used the qualified target reader: %v", err)
	}
	if _, err := reader.GetTarget(t.Context(), fixture.scope.Address.EnvironmentID); err != nil || calls != 1 {
		t.Fatalf("the bound Environment could not read its target: %v", err)
	}
}

func TestQualificationRouteKeepsExistingListenerPrivilegesScoped(t *testing.T) {
	fixture := newDatabaseReferenceTestAuthority(t)
	legacy := AssignmentDatabaseQualificationPeer{URI: fixture.clientLeaf.URIs[0].String(), SPKISHA256: sha256.Sum256(fixture.clientLeaf.RawSubjectPublicKeyInfo)}
	pair, err := loadKeyPair(fixture.client.CertificateFile, fixture.client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	qualifier := orderAdmissionTestClientPair(t, fixture.dir, fixture.ca, fixture.caKey, "qualifier", "spiffe://database.example/qualifier", 41)
	peer := AssignmentDatabaseQualificationPeer{URI: qualifier.Leaf.URIs[0].String(), SPKISHA256: sha256.Sum256(qualifier.Leaf.RawSubjectPublicKeyInfo)}
	listen := effectTestListener(t)
	server, err := ownerListener(ControllerListener{Address: listen.Addr().String(), CertificateFile: fixture.serving.CertificateFile,
		KeyFile: fixture.serving.KeyFile, ClientCAFile: fixture.ca}, "qualification fixture", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(legacy.URI, legacy.SPKISHA256, &state) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !databaseOwnerPeerIdentity(legacy.URI, legacy.SPKISHA256, r.TLS) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	var qualified atomic.Int32
	handler := qualificationOwnerHandler(AssignmentDatabaseQualificationCapturePath, 16, time.Second, peer,
		func(context.Context, []byte) ([]byte, error) {
			qualified.Add(1)
			return []byte(`{"version":1}`), nil
		})
	if err := mountQualificationAuthority(server, AssignmentDatabaseQualificationCapturePath, peer, handler); err != nil {
		t.Fatal(err)
	}
	effectTestServe(t, server, listen)
	roots, err := LoadRoots(fixture.ca)
	if err != nil {
		t.Fatal(err)
	}
	base := "https://" + listen.Addr().String()
	for _, tc := range []struct {
		pair tls.Certificate
		path string
		body string
		want int
	}{
		{pair, "/existing", "{}", http.StatusNoContent},
		{qualifier, "/existing", "{}", http.StatusForbidden},
		{pair, AssignmentDatabaseQualificationCapturePath, "{}", http.StatusForbidden},
		{qualifier, AssignmentDatabaseQualificationCapturePath, "{}", http.StatusOK},
		{qualifier, AssignmentDatabaseQualificationCapturePath, `{"oversized":12345}`, http.StatusRequestEntityTooLarge},
		{pair, AssignmentDatabaseQualificationCapturePath, `{"oversized":12345}`, http.StatusForbidden},
	} {
		client := cnpgAuditTestClient(t, roots, tls.VersionTLS13, tc.pair)
		status, _, err := cnpgAuditTestPost(t.Context(), client, base+tc.path, []byte(tc.body))
		if status != tc.want || err != nil {
			t.Fatalf("route %s returned %d instead of %d: %v", tc.path, status, tc.want, err)
		}
	}
	if qualified.Load() != 1 {
		t.Fatalf("wrong number of qualified requests: %d", qualified.Load())
	}
}
