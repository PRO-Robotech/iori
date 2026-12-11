// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

type vaultCredentialBinderFunc func(context.Context, access.Actor, string) (context.Context, context.CancelFunc, error)

func (f vaultCredentialBinderFunc) BindCredential(ctx context.Context, actor access.Actor, bearer string) (context.Context, context.CancelFunc, error) {
	return f(ctx, actor, bearer)
}

type vaultEdgeAuthority struct{ actor access.Actor }

func (a vaultEdgeAuthority) Authenticate(context.Context, string) (access.Actor, error) {
	return a.actor, nil
}

func (a vaultEdgeAuthority) Check(context.Context, access.Actor, string, string) (bool, error) {
	return false, nil
}

func TestProtectedVaultCredentialStopsBeforeService(t *testing.T) {
	const path = "/iori/v1/configs/icf-00000000000000001"
	const deletePath = path + "?expectedVersion=1"
	const spec = "/iori/v1/environments/ien-00000000000000001:validateSpec"
	for _, test := range []struct {
		name         string
		method       string
		path         string
		headers      []string
		bindErr      error
		wantStatus   int
		wantBindings int
	}{
		{name: "missing before delete", method: http.MethodDelete, path: deletePath, wantStatus: http.StatusUnauthorized},
		{name: "duplicate before delete", method: http.MethodDelete, path: deletePath, headers: []string{"Bearer vault", "Bearer vault"}, wantStatus: http.StatusUnauthorized},
		{name: "denied before delete", method: http.MethodDelete, path: deletePath, headers: []string{"Bearer vault"}, bindErr: access.ErrUnauthenticated, wantStatus: http.StatusUnauthorized, wantBindings: 1},
		{name: "missing before values", method: http.MethodGet, path: path + "?includeValues=true", wantStatus: http.StatusUnauthorized},
		{name: "bound values", method: http.MethodGet, path: path + "?includeValues=true", headers: []string{"Bearer vault"}, wantStatus: http.StatusNoContent, wantBindings: 1},
		{name: "ordinary metadata", method: http.MethodGet, path: path, wantStatus: http.StatusNoContent},
		{name: "optional spec credential is verified", method: http.MethodPost, path: spec, headers: []string{"Bearer vault"}, bindErr: access.ErrUnauthenticated, wantStatus: http.StatusUnauthorized, wantBindings: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			type boundKey struct{}
			var binds, serviceCalls, finished int
			actor := access.Actor{SubjectID: "user:example", ClientID: "iori", Level: 1, ExpiresAt: time.Now().Add(time.Minute)}
			handler := &edge{
				authority: vaultEdgeAuthority{actor: actor}, vaultEnabled: true,
				vaultCredentials: vaultCredentialBinderFunc(func(ctx context.Context, got access.Actor, bearer string) (context.Context, context.CancelFunc, error) {
					binds++
					if got != actor || bearer != "vault" {
						t.Fatal("unexpected protected admission input")
					}
					if test.bindErr != nil {
						return nil, nil, test.bindErr
					}
					return context.WithValue(ctx, boundKey{}, true), func() { finished++ }, nil
				}),
				next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					serviceCalls++
					if r.Header.Get(wirejson.VaultAuthorizationHeader) != "" || r.Header.Get("Authorization") != "" {
						t.Fatal("raw credential left the HTTP edge")
					}
					if bound, _ := r.Context().Value(boundKey{}).(bool); bound != (test.wantBindings > 0) {
						t.Fatal("credential binding was lost at dispatch")
					}
					w.WriteHeader(http.StatusNoContent)
				}),
			}
			req := httptest.NewRequest(test.method, test.path, nil)
			req.Header.Set("Authorization", "Bearer iori")
			for _, value := range test.headers {
				req.Header.Add(wirejson.VaultAuthorizationHeader, value)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			wantCalls, wantFinished := 0, 0
			if test.wantStatus == http.StatusNoContent {
				wantCalls = 1
				wantFinished = test.wantBindings
			}
			if response.Code != test.wantStatus || binds != test.wantBindings || serviceCalls != wantCalls || finished != wantFinished {
				t.Fatalf("status=%d binds=%d service=%d finish=%d", response.Code, binds, serviceCalls, finished)
			}
		})
	}
}
