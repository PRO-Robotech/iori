// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type roleReadBackFunc func(context.Context, Scope) (bool, error)

func (f roleReadBackFunc) VerifyRole(ctx context.Context, scope Scope) (bool, error) {
	return f(ctx, scope)
}

func assertProjectedRole(t *testing.T, profile Profile, full Scope) {
	t.Helper()
	input, ok := projectRoleOwnerScope(full)
	if !ok {
		t.Fatal("valid grant did not produce its wire scope")
	}
	derived, err := deriveProjectedRole(roleOwnerRequest{AttemptID: full.AttemptID, Scope: input}, profile)
	if err != nil || derived.Role != full.Role || derived.Policy != full.Policy || derived.VaultPath != full.VaultPath ||
		derived.ACL != full.ACL || !reflect.DeepEqual(derived.RoleProfile, full.RoleProfile) ||
		!reflect.DeepEqual(derived.Authorizations, full.Authorizations) {
		t.Fatalf("role proof did not derive the same role and policy: %v", err)
	}
}

func proofOwnerFixture(f *issuerFixture) RoleProofOwnerConfig {
	return RoleProofOwnerConfig{Profile: f.config.Profile, CallerURI: "spiffe://test.example/iori/role-reader",
		ExchangeCaller: f.config.Caller, ExchangeAudience: f.config.Audience, SigningKey: f.roleKey,
		Projects: []RoleProject{{AccountID: f.scope.AccountID, ProjectID: f.scope.ProjectID}}, Timeout: time.Second}
}

func TestRoleProofOwnerSignsExactReadBackForIssuer(t *testing.T) {
	for _, write := range []bool{false, true} {
		name := "published"
		if write {
			name = "reserved"
		}
		t.Run(name, func(t *testing.T) {
			f := newIssuerFixture(t, write)
			f.issuer.now = time.Now
			var reads atomic.Int32
			handler, err := NewRoleProofOwner(proofOwnerFixture(f), roleReadBackFunc(func(_ context.Context, s Scope) (bool, error) {
				reads.Add(1)
				if s.Role != f.scope.Role || s.Policy != f.scope.Policy || s.VaultPath != f.scope.VaultPath ||
					!reflect.DeepEqual(s.RoleProfile, f.scope.RoleProfile) || s.MarkerDigest != "" || s.RegistrationSourceVersion != "" {
					return false, errors.New("unexpected reconstructed role")
				}
				return true, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewRoleOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, roleOwnerTestTLS(t, handler.ServeHTTP))
			if err != nil {
				t.Fatal(err)
			}
			request := roleOwnerTestRequest(f.scope, f.config.Caller)
			window := evidenceWindow{started: request.StartedAt, deadline: request.Deadline, expires: request.Deadline.Truncate(time.Second)}
			metadata, err := f.issuer.signMetadata(f.scope, window, sha256.Sum256([]byte("fixture actor")))
			if err != nil {
				t.Fatal(err)
			}
			request.MetadataHash = taggedSHA256([]byte(metadata.jws))
			role, err := client.ReadBackRole(t.Context(), request)
			if err != nil || reads.Load() != 1 {
				t.Fatalf("read back role through mTLS: %v", err)
			}
			if proof, ok := f.issuer.verifyRole(f.scope, window, metadata, role); !ok || proof.jti == metadata.jti {
				t.Fatal("the production issuer rejected the role owner proof")
			}
		})
	}
}

func TestRoleProofOwnerRejectsScopeAndUncertainReadBack(t *testing.T) {
	f := newIssuerFixture(t, false)
	config := proofOwnerFixture(f)
	config.Timeout = 60 * time.Millisecond
	var reads, mode atomic.Int32
	handler, err := NewRoleProofOwner(config, roleReadBackFunc(func(ctx context.Context, _ Scope) (bool, error) {
		reads.Add(1)
		switch mode.Load() {
		case 1:
			return false, nil
		case 2:
			return false, errors.New("private dependency detail")
		default:
			<-ctx.Done()
			return true, nil
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	tlsFixture := roleOwnerTestTLS(t, handler.ServeHTTP)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: tlsFixture.RootCAs, Certificates: []tls.Certificate{tlsFixture.ClientCertificate}}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	send := func(t *testing.T, packet roleOwnerRequest, prepend string, wantStatus int) {
		t.Helper()
		body, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		body, err = jcs.Transform(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tlsFixture.Origin+roleOwnerPath, strings.NewReader(prepend+string(body)))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != wantStatus || response.Header.Get("Cache-Control") != "no-store" ||
			bytes.Contains(raw, []byte("private dependency detail")) || bytes.Contains(raw, []byte("roleJws")) {
			t.Fatalf("expected safe refusal %d, got %d: %v", wantStatus, response.StatusCode, err)
		}
	}
	newPacket := func(t *testing.T) roleOwnerRequest {
		t.Helper()
		request := roleOwnerTestRequest(f.scope, f.config.Caller)
		projected, ok := projectRoleOwnerScope(f.scope)
		if !ok {
			t.Fatal("fixture scope could not be projected")
		}
		return roleOwnerRequest{Version: 1, InstallationID: f.scope.InstallationID, AttemptID: f.scope.AttemptID,
			Caller: request.Caller, ProfileDigest: f.scope.VaultProfileDigest, MetadataHash: request.MetadataHash,
			StartedAtMS: decimal(request.StartedAt.UnixMilli()), DeadlineMS: decimal(request.Deadline.UnixMilli()), Scope: projected}
	}
	for _, test := range []struct {
		name   string
		status int
		edit   func(*roleOwnerRequest)
	}{
		{"foreign project", http.StatusForbidden, func(p *roleOwnerRequest) { p.Scope.ProjectID = "foreign-project" }},
		{"foreign installation", http.StatusForbidden, func(p *roleOwnerRequest) { p.InstallationID = "foreign-installation" }},
		{"foreign caller", http.StatusForbidden, func(p *roleOwnerRequest) { p.Caller = "spiffe://test.example/foreign" }},
		{"wrong profile", http.StatusForbidden, func(p *roleOwnerRequest) { p.ProfileDigest = taggedSHA256([]byte("different profile")) }},
		{"wrong RPC kind", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.RPC = ioriv1.SecretService_ReadValue_FullMethodName }},
		{"wrong operation", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.Operation = vaultkv.OperationCASCreate }},
		{"noncanonical version", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.ResourceVersion = "05" }},
		{"direct ACL path", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.ACLPath = f.scope.ACL.Path }},
		{"direct ACL digest", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.ACLDigest = f.scope.ACLDigest }},
		{"direct scope digest", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.ScopeDigest = f.scope.RoleDigest }},
		{"read carries subject", http.StatusBadRequest, func(p *roleOwnerRequest) { p.Scope.SubjectID = "user:extra" }},
		{"bad id", http.StatusBadRequest, func(p *roleOwnerRequest) { p.AttemptID = "bad" }},
		{"bad hash", http.StatusBadRequest, func(p *roleOwnerRequest) { p.MetadataHash = "bad" }},
		{"expired", http.StatusServiceUnavailable, func(p *roleOwnerRequest) { p.DeadlineMS = p.StartedAtMS }},
		{"future start", http.StatusServiceUnavailable, func(p *roleOwnerRequest) { p.StartedAtMS = decimal(time.Now().Add(time.Second).UnixMilli()) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet := newPacket(t)
			test.edit(&packet)
			send(t, packet, "", test.status)
		})
	}
	send(t, newPacket(t), " ", http.StatusBadRequest)
	send(t, newPacket(t), strings.Repeat(" ", maxRoleOwnerRequest), http.StatusRequestEntityTooLarge)
	if reads.Load() != 0 {
		t.Fatal("an invalid envelope reached the role read-back backend")
	}
	for _, value := range []int32{0, 1, 2} {
		mode.Store(value)
		send(t, newPacket(t), "", http.StatusServiceUnavailable)
	}
	if reads.Load() != 3 {
		t.Fatal("expected one read-back for each unavailable role decision")
	}

	foreignConfig := config
	foreignConfig.CallerURI = "spiffe://test.example/iori/other-reader"
	foreign, err := NewRoleProofOwner(foreignConfig, roleReadBackFunc(func(context.Context, Scope) (bool, error) {
		reads.Add(1)
		return true, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	foreignClient, err := NewRoleOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, roleOwnerTestTLS(t, foreign.ServeHTTP))
	if err != nil {
		t.Fatal(err)
	}
	if proof, err := foreignClient.ReadBackRole(t.Context(), roleOwnerTestRequest(f.scope, f.config.Caller)); err == nil || proof != "" || reads.Load() != 3 {
		t.Fatal("unapproved but CA-valid peer reached role read-back")
	}
}

func TestRoleProofWindowFloorsExpiration(t *testing.T) {
	start := time.Date(2026, 11, 20, 12, 12, 12, 100*int(time.Millisecond), time.UTC)
	packet := roleOwnerRequest{StartedAtMS: decimal(start.UnixMilli()), DeadlineMS: decimal(start.Add(maxWindow).UnixMilli())}
	window, ok := parseRoleProofWindow(packet, start.Add(time.Second))
	if !ok || !window.expires.Equal(start.Add(maxWindow).Truncate(time.Second)) {
		t.Fatal("expected an exact rounded role-proof window")
	}
	if _, ok := parseRoleProofWindow(packet, window.expires); ok {
		t.Fatal("accepted a request at its rounded expiration")
	}
	packet.DeadlineMS = decimal(start.Add(maxWindow + time.Millisecond).UnixMilli())
	if _, ok := parseRoleProofWindow(packet, start); ok {
		t.Fatal("accepted a request exceeding the proof window")
	}
}
