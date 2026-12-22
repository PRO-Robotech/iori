// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestACLAdmissionRequiresFreshDirectKanameSubject(t *testing.T) {
	actor := access.Actor{AccountID: "account", SubjectID: "service_account:sva1", ClientID: "soc1", DirectAudience: vaultprojection.ACLOrigin, ExpiresAt: time.Now().Add(time.Minute)}
	binding := ACLFederation{AccountID: "account", ClientID: "soc1", ServiceAccountID: "sva1", Audience: vaultprojection.ACLOrigin}
	var lookups, reads, writes int
	var denied error
	check := func(r *http.Request) {
		if _, ok := r.Context().Deadline(); !ok || len(r.Header.Values("Authorization")) != 0 {
			t.Fatal("unscoped request or forwarded credential")
		}
	}
	handler := aclAdmission{binding: binding, authenticate: func(ctx context.Context, token string) (access.Actor, error) {
		if token != "raw.access.token" {
			t.Fatal("unexpected credential")
		}
		lookups++
		return actor, denied
	}, reader: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { check(r); reads++ }), control: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { check(r); writes++ })}
	send := func(path string, alter func(*http.Request)) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Host = strings.TrimPrefix(vaultprojection.ACLOrigin, "https://")
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		req.Header.Set("Authorization", "Bearer raw.access.token")
		if alter != nil {
			alter(req)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable reply")
		}
		return response.Code
	}
	if send(vaultgrant.NativeWorkloadCatalogPath, nil) != 200 || send(vaultprojection.ReservePath, nil) != 200 {
		t.Fatal("missing installed route")
	}
	denied = access.ErrUnauthenticated
	if send(vaultprojection.SettlePath, nil) != 401 {
		t.Fatal("revoked token accepted")
	}
	denied = access.ErrUnavailable
	if send(vaultprojection.SettlePath, nil) != 503 || lookups != 4 {
		t.Fatal("missing fresh lookup")
	}
	denied = nil
	valid := actor
	for _, bad := range []func(){
		func() { actor.AccountID = "other" }, func() { actor.SubjectID = "service_account:sva2" },
		func() { actor.ClientID = "soc2" }, func() { actor.DirectAudience = "" }, func() { actor.ExpiresAt = time.Now().Add(-time.Second) },
	} {
		actor = valid
		bad()
		if send(vaultprojection.HeadPath, nil) != 403 {
			t.Fatal("wrong subject or stale grant accepted")
		}
	}
	actor = valid
	n := lookups
	for _, path := range []string{vaultgrant.DatabaseTargetPath, DatabaseLoginPath, vaultprojection.HeadPath + "?other=1", "/v1/other", "/v1/%72ead-vault-projection-head"} {
		if send(path, nil) != 403 {
			t.Fatalf("unexpected route %q", path)
		}
	}
	for _, alter := range []func(*http.Request){
		func(r *http.Request) { r.TLS = nil }, func(r *http.Request) { r.TLS.Version = tls.VersionTLS12 },
		func(r *http.Request) { r.TLS.PeerCertificates = []*x509.Certificate{{}} },
		func(r *http.Request) { r.Host = "iori-api-projection.prt-iori.svc.cluster.local:11443" },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer another.access.token") },
		func(r *http.Request) { r.Header.Set("X-Vault-Token", "forbidden") },
		func(r *http.Request) { r.Header.Del("Authorization") }, func(r *http.Request) { r.Method = "GET" },
	} {
		if send(vaultprojection.FencePath, alter) < 400 {
			t.Fatal("invalid transport admitted")
		}
	}
	if lookups != n || reads != 1 || writes != 1 {
		t.Fatalf("unauthorized dispatch %d/%d/%d", lookups, reads, writes)
	}
}
