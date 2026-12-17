// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const roleOwnerTestPeerURI = "spiffe://test.example/vault/role-owner"

func TestProjectionOwnerBindsReadToSubjectAndSeparateEndpoint(t *testing.T) {
	f := newIssuerFixtureForMode(t, false, vaultkv.AuthKanameJWT)
	var calls atomic.Int32
	config := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		data, err := io.ReadAll(r.Body)
		var packet roleOwnerRequest
		if err != nil || !jwsv1.DecodeCanonical(data, &packet) || packet.Version != 2 ||
			r.Method != http.MethodPost || r.URL.RequestURI() != projectionOwnerPath ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("projection client did not use the canonical mTLS v2 request")
		}
		scope := f.scope
		if packet.Scope.SubjectID != scope.SubjectID || packet.Scope.ClientID != scope.ClientID ||
			packet.Scope.ACLPath != scope.ACL.Path || packet.Scope.ACLDigest != scope.ACLDigest ||
			packet.Scope.ScopeDigest != scope.RoleDigest || packet.Scope.IntentID != "" ||
			packet.Scope.ResourceVersion != scope.Version || packet.Scope.RPC != scope.RPC {
			t.Error("projection request did not bind the exact read and principal")
		}
		if call == 2 {
			// A legacy proof wrapped in the correct v2 response still fails.
			packet.Version = 1
		}
		reply := roleOwnerTestReply(t, packet, scope, f.roleKey, nil)
		reply.Version = 2
		roleOwnerTestWrite(t, w, reply, nil)
	})
	owner, err := NewProjectionOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, config)
	if err != nil {
		t.Fatal(err)
	}
	request := roleOwnerTestRequest(f.scope, f.config.Caller)
	if _, err := owner.ReadBackRole(t.Context(), request); err != vaultkv.ErrUnavailable || calls.Load() != 0 {
		t.Fatalf("wrong mode reached projection owner: %v, calls %d", err, calls.Load())
	}
	request.AuthMode = vaultkv.AuthKanameJWT
	raw, err := owner.ReadBackRole(t.Context(), request)
	var claims roleClaims
	if _, ok := jwsv1.DecodeBounded(raw, projectionType, maxEvidenceBytes, &claims); err != nil || !ok ||
		claims.ProjectionRevision != projectionTestRevision || claims.ProjectionDigest == "" {
		t.Fatalf("exact projection proof was not returned: %v", err)
	}
	request = roleOwnerTestRequest(f.scope, f.config.Caller)
	request.AuthMode = vaultkv.AuthKanameJWT
	if _, err := owner.ReadBackRole(t.Context(), request); err != vaultkv.ErrUnavailable || calls.Load() != 2 {
		t.Fatalf("legacy proof passed in direct mode: %v, calls %d", err, calls.Load())
	}
}

func TestRoleOwnerSendsCanonicalExactProjection(t *testing.T) {
	for _, write := range []bool{false, true} {
		name := "published config"
		if write {
			name = "reserved delete marker"
		}
		t.Run(name, func(t *testing.T) {
			f := newIssuerFixture(t, write)
			scope := f.scope
			if write {
				req := f.request
				req.Access.RPC, req.Access.ExpectedVersion = ioriv1.ConfigService_Delete_FullMethodName, req.Target.Version
				req.Target.RetireOperationID = req.Access.IntentID
				setScopeFixturePath(t, &req)
				var err error
				scope, err = Derive(req, f.config.Profile)
				if err != nil {
					t.Fatal(err)
				}
			}
			var calls atomic.Int32
			config := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				packet, raw := roleOwnerTestRead(t, r)
				if packet.InstallationID != scope.InstallationID || packet.AttemptID != scope.AttemptID ||
					packet.Caller != f.config.Caller || packet.ProfileDigest != scope.VaultProfileDigest ||
					packet.MetadataHash != roleOwnerTestMetadataHash() ||
					packet.Scope.AccountID != scope.AccountID || packet.Scope.ProjectID != scope.ProjectID ||
					packet.Scope.ApplicationID != scope.ApplicationID || packet.Scope.EnvironmentID != scope.EnvironmentID ||
					packet.Scope.Kind != scope.Kind || packet.Scope.ResourceID != scope.ResourceID ||
					packet.Scope.ResourceVersion != scope.Version || packet.Scope.RPC != scope.RPC ||
					packet.Scope.Operation != scope.Operation || packet.Scope.Purpose != scope.Purpose {
					t.Error("role request did not preserve the exact scope")
				}
				if write {
					if packet.Scope.SubjectID != scope.SubjectID || packet.Scope.ClientID != scope.ClientID ||
						packet.Scope.IntentID != scope.IntentID {
						t.Error("mutation did not receive the exact owner identity and intent")
					}
				} else {
					for _, key := range []string{`"subjectId"`, `"clientId"`, `"intentId"`} {
						if bytes.Contains(raw, []byte(key)) {
							t.Error("published Config.Get disclosed a mutation-only field")
						}
					}
				}
				for _, private := range []string{issuerTestBearer, issuerTestValue, scope.Role, scope.Policy, scope.VaultPath,
					scope.RoleDigest, scope.ACLDigest, scope.MarkerDigest, `"metadataJws"`, `"accessTokenHash"`} {
					if private != "" && bytes.Contains(raw, []byte(private)) {
						t.Error("owner request disclosed a field outside the minimal scope")
					}
				}
				reply := roleOwnerTestReply(t, packet, scope, f.roleKey, nil)
				roleOwnerTestWrite(t, w, reply, nil)
			})
			client, err := NewRoleOwner(scope.InstallationID, f.config.Caller, scope.VaultProfileDigest, config)
			if err != nil {
				t.Fatal(err)
			}
			request := roleOwnerTestRequest(scope, f.config.Caller)
			proof, err := client.ReadBackRole(t.Context(), request)
			var claims roleClaims
			if _, ok := jwsv1.DecodeBounded(proof, roleType, maxEvidenceBytes, &claims); err != nil || !ok ||
				claims.AttemptID != scope.AttemptID || calls.Load() != 1 ||
				claims.StartedAtMS != decimal(request.StartedAt.UnixMilli()) || claims.DeadlineMS != decimal(request.Deadline.UnixMilli()) {
				t.Fatalf("exact role proof was not returned: %v, requests %d", err, calls.Load())
			}
		})
	}
}

func TestRoleOwnerRejectsUnboundOrNoncanonicalReplies(t *testing.T) {
	for _, test := range []struct {
		name   string
		claims func(*roleClaims)
		reply  func(*roleOwnerResponse)
		edit   func([]byte) []byte
	}{
		{name: "wrong echoed attempt", reply: func(r *roleOwnerResponse) { r.AttemptID = testGrantAttemptID }},
		{name: "wrong echoed metadata hash", reply: func(r *roleOwnerResponse) { r.MetadataHash = taggedSHA256([]byte("another proof")) }},
		{name: "wrong role proof attempt", claims: func(c *roleClaims) { c.AttemptID = testGrantAttemptID }},
		{name: "wrong role proof profile", claims: func(c *roleClaims) { c.VaultProfileDigest = taggedSHA256([]byte("another profile")) }},
		{name: "wrong role proof ACL", claims: func(c *roleClaims) { c.ACLDigest = taggedSHA256([]byte("another ACL")) }},
		{name: "expired role proof", claims: func(c *roleClaims) { c.ExpiresAt = time.Now().Unix() }},
		{name: "noncanonical response", edit: func(raw []byte) []byte { return append([]byte(" "), raw...) }},
		{name: "unknown response field", edit: func(raw []byte) []byte {
			return append(bytes.TrimSuffix(raw, []byte("}")), []byte(`,"zz":true}`)...)
		}},
		{name: "noncompact proof", reply: func(r *roleOwnerResponse) { r.RoleJWS = "not.a.proof" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newIssuerFixture(t, false)
			var calls atomic.Int32
			config := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				packet, _ := roleOwnerTestRead(t, r)
				reply := roleOwnerTestReply(t, packet, f.scope, f.roleKey, test.claims)
				if test.reply != nil {
					test.reply(&reply)
				}
				roleOwnerTestWrite(t, w, reply, test.edit)
			})
			client, err := NewRoleOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, config)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := client.ReadBackRole(t.Context(), roleOwnerTestRequest(f.scope, f.config.Caller))
			if err != vaultkv.ErrUnavailable || proof != "" || calls.Load() != 1 {
				t.Fatalf("invalid role owner response escaped failure or was retried: %v, requests %d", err, calls.Load())
			}
		})
	}
}

func TestRoleOwnerRejectsForeignOrExpiredAttemptBeforeHTTP(t *testing.T) {
	f := newIssuerFixture(t, false)
	var calls atomic.Int32
	config := roleOwnerTestTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	client, err := NewRoleOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, config)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*RoleRequest)
	}{
		{"expired window", func(r *RoleRequest) {
			r.StartedAt = r.StartedAt.Add(-4 * time.Second)
			r.Deadline = r.Deadline.Add(-4 * time.Second)
		}},
		{"unbounded window", func(r *RoleRequest) { r.Deadline = r.Deadline.Add(time.Millisecond) }},
		{"foreign installation", func(r *RoleRequest) { r.Scope.InstallationID = "different" }},
		{"foreign caller", func(r *RoleRequest) { r.Caller += "-different" }},
		{"foreign profile", func(r *RoleRequest) { r.Scope.VaultProfileDigest = taggedSHA256([]byte("different")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := roleOwnerTestRequest(f.scope, f.config.Caller)
			test.mutate(&request)
			if proof, err := client.ReadBackRole(t.Context(), request); err != vaultkv.ErrUnavailable || proof != "" {
				t.Fatalf("invalid owner request escaped failure: %v", err)
			}
		})
	}
	config.PeerURI += "-different"
	foreign, err := NewRoleOwner(f.scope.InstallationID, f.config.Caller, f.scope.VaultProfileDigest, config)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := foreign.ReadBackRole(t.Context(), roleOwnerTestRequest(f.scope, f.config.Caller))
	if err != vaultkv.ErrUnavailable || proof != "" || calls.Load() != 0 {
		t.Fatalf("invalid request or peer reached HTTP: %v, requests %d", err, calls.Load())
	}
}

func roleOwnerTestRequest(scope Scope, caller string) RoleRequest {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return RoleRequest{Scope: scope, Caller: caller, MetadataHash: roleOwnerTestMetadataHash(), StartedAt: now, Deadline: now.Add(3 * time.Second)}
}

func roleOwnerTestMetadataHash() string {
	return taggedSHA256([]byte("synthetic signed metadata compact bytes"))
}

func roleOwnerTestRead(t *testing.T, r *http.Request) (roleOwnerRequest, []byte) {
	t.Helper()
	var packet roleOwnerRequest
	raw, err := io.ReadAll(r.Body)
	if err != nil || !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != 1 ||
		r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/read-back-role" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" ||
		r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		t.Error("role owner received a malformed request or untrusted transport")
	}
	return packet, raw
}

func roleOwnerTestReply(t *testing.T, packet roleOwnerRequest, scope Scope, key SigningKey, edit func(*roleClaims)) roleOwnerResponse {
	t.Helper()
	return signedRoleTestReply(t, packet, scope, key, edit, false)
}

func signedRoleTestReply(t *testing.T, packet roleOwnerRequest, scope Scope, key SigningKey, edit func(*roleClaims), protected bool) roleOwnerResponse {
	t.Helper()
	now := time.Now().UTC()
	issued := now.Unix()
	deadlineMS, err := strconv.ParseInt(packet.DeadlineMS, 10, 64)
	if err != nil {
		t.Error("could not read fixture role deadline")
	}
	claims := roleClaims{
		evidenceClaims: evidenceClaims{
			SV: 1, Issuer: key.Issuer, Audience: "kaname-role-test", IssuedAt: issued, NotBefore: issued,
			ExpiresAt: min(issued+2, time.UnixMilli(deadlineMS).Unix()),
			JTI:       testGrantRoleJTI, InstallationID: packet.InstallationID, Caller: packet.Caller, AttemptID: packet.AttemptID,
			StartedAtMS: packet.StartedAtMS, DeadlineMS: packet.DeadlineMS,
		},
		MetadataHash: packet.MetadataHash, Role: scope.Role, Policy: scope.Policy, RoleDigest: scope.RoleDigest,
		ACLDigest: scope.ACLDigest, VaultProfileDigest: scope.VaultProfileDigest, VaultPath: scope.VaultPath,
		ObservedAtMS: decimal(now.UnixMilli()),
	}
	typ := roleType
	if packet.Version == 2 {
		typ, claims.SV = projectionType, 2
		claims.ProjectionRevision, claims.ProjectionDigest = projectionTestRevision, issuerTestDigest("applied projection")
	}
	if edit != nil {
		edit(&claims)
	}
	var payload any = claims
	if protected {
		payload = protectedRoleClaims{roleClaims: claims, Expiry: projectionNumericDate(time.UnixMilli(deadlineMS))}
	}
	proof, err := signEd25519(key, typ, payload)
	if err != nil {
		t.Error("could not sign fixture role proof")
	}
	return roleOwnerResponse{Version: packet.Version, AttemptID: packet.AttemptID, MetadataHash: packet.MetadataHash, RoleJWS: proof}
}

func roleOwnerTestWrite(t *testing.T, w http.ResponseWriter, reply roleOwnerResponse, edit func([]byte) []byte) {
	t.Helper()
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Error("could not encode role owner reply")
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil {
		t.Error("could not canonicalize role owner fixture reply")
	}
	if edit != nil {
		canonical = edit(canonical)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(canonical)
}

func roleOwnerTestTLS(t *testing.T, handler http.HandlerFunc) ownerhttp.Config {
	t.Helper()
	return roleOwnerTestTLSClient(t, "spiffe://test.example/iori/role-reader", handler)
}

func roleOwnerTestTLSClient(t *testing.T, clientURI string, handler http.HandlerFunc) ownerhttp.Config {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "role owner test CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	issue := func(serial int64, usage x509.ExtKeyUsage, uri string, ips ...net.IP) tls.Certificate {
		t.Helper()
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(serial)}, ed25519.SeedSize))
		peer, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			URIs: []*url.URL{peer}, IPAddresses: ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, rootCert, key.Public(), rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key}
	}
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{issue(2, x509.ExtKeyUsageServerAuth, roleOwnerTestPeerURI, net.ParseIP("127.0.0.1"))},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ownerhttp.Config{
		Origin: server.URL, PeerURI: roleOwnerTestPeerURI, RootCAs: roots,
		ClientCertificate: issue(3, x509.ExtKeyUsageClientAuth, clientURI),
		Path:              "/unconfigured", RequestLimit: 1, ResponseLimit: 1,
	}
}
