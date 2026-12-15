// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

func TestFederatedControllerRenewalUsesFreshAssertionsAndExactResult(t *testing.T) {
	world := newControllerEnrollmentWorld(t, "")
	assertions := []string{"first.assertion.signature", "next.assertion.signature", "later.assertion.signature"}
	var nativeCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		index := int(nativeCalls.Add(1)) - 1
		if index >= len(assertions) || req.Method != http.MethodPost || req.URL.Path != controllerTokenPath ||
			req.Header.Get("Authorization") != "" || req.ParseForm() != nil || len(req.PostForm) != 3 ||
			!slices.Equal(req.PostForm["audience"], []string{controllerTestAudience}) ||
			!slices.Equal(req.PostForm["assertion"], []string{assertions[index]}) ||
			!slices.Equal(req.PostForm["grant_type"], []string{tokenpolicy.GrantTypeJWTBearer}) {
			t.Error("Kaname received a wrong, duplicated or leaked assertion")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if index == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if index == 2 {
			world.mode = "extra signed audiences"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": world.token(index), "token_type": "Bearer", "expires_in": 900, "scope": "",
		})
	}))
	defer server.Close()
	world.issuance = server
	config := world.configuration()
	var fresh int
	minter, err := OpenFederatedControllerCredentialMinter(FederatedControllerMinterConfig{
		Profile: ControllerCredentialProfile{
			Issuer: server.URL, Audience: controllerTestAudience, ServiceAccountID: controllerTestSA,
			AccountID: controllerTestAccount, PeerURI: config.ControllerPeerURI, ClientID: controllerTestClient,
		},
		Issuance: config.Issuance, TokenKeys: config.TokenKeys, ReadTokenKey: config.ReadTokenKey,
		MaxTokenTTL: 15 * time.Minute, TrustExpiresAt: time.Now().Add(time.Hour),
		FreshAssertion: func(context.Context) ([]byte, error) {
			assertion := []byte(assertions[fresh])
			fresh++
			return assertion, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer minter.Close()
	for index := range assertions {
		token, err := minter.Mint(t.Context())
		if index == 1 {
			if err != nil || token.Bearer == "" {
				t.Fatal("exact replacement credential failed:", err)
			}
		} else if err == nil || token.Bearer != "" {
			t.Fatal("failed or mismatched credential escaped verification")
		}
	}
	if fresh != len(assertions) || nativeCalls.Load() != int32(len(assertions)) {
		t.Fatal("each exchange must use exactly one newly acquired assertion")
	}
}
