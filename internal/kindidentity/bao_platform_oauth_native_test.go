// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestNativeOpenBaoPortalOAuthPublisher(t *testing.T) {
	ctx := t.Context()
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
	actor := foundationOAuthPublisher()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwt := databaseOfferFixtureJWT(t, key, time.Now(), actor, actor.Audience(), nil)
	credentials := map[string]databaseDataProbeReviewCredential{
		actor.Audience(): {jwt: jwt, role: actor, uid: databaseTokenTestSAUID},
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, reviews))
	defer kube.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	reader := foundationConsumerRoles()[0]
	setup := []foundationWrite{
		{"sys/auth/" + FoundationAuthMount, map[string]string{"type": "kubernetes"}},
		{FoundationKubernetesConfigPath, map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
			"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true}},
		{"sys/mounts/" + platformsecrets.Mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}},
		{FoundationKVConfigPath, map[string]bool{"cas_required": true}},
		foundationRolePolicyWrite(reader, foundationOAuthRules(false)),
	}
	setup = append(setup, foundationRoleWrites(actor, foundationOAuthRules(true))...)
	for _, write := range setup {
		body, err := json.Marshal(write.data)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, write.path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}

	token, until, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", jwt, databaseTokenTestSAUID,
		actor, FoundationTokenTTLSeconds*time.Second)
	if err != nil || reviews.Load() != 1 {
		t.Fatalf("could not authenticate the production OAuth management role: %v", err)
	}
	writerSession := platformKubernetesSession{bao: bao, token: token, until: until}
	store, err := platformsecrets.OpenOAuthEnrollmentWriter(platformsecrets.OAuthVault,
		func(ctx context.Context, method, path string, body []byte) (map[string]any, error) {
			data, err := writerSession.call(ctx, method, path, body)
			if errors.Is(err, errPlatformPortalNotFound) {
				err = platformsecrets.ErrNotFound
			}
			return data, err
		})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ConfirmCredentials(ctx); !errors.Is(err, platformsecrets.ErrNotFound) {
		t.Fatalf("expected absence before create: %v", err)
	}
	if _, err := store.ReadClaim(ctx); !errors.Is(err, platformsecrets.ErrNotFound) {
		t.Fatalf("expected no prior claim: %v", err)
	}
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: strings.Repeat("a", 32), Binding: strings.Repeat("b", 64)}
	if err := store.CreateClaim(ctx, claim); err != nil {
		t.Fatal(err)
	}
	if current, err := store.ReadClaim(ctx); err != nil || current != claim {
		t.Fatalf("could not confirm claim: %v", err)
	}
	material := platformsecrets.OAuthEnrollmentCredentials{Claim: claim, Client: kanameauthority.InteractiveClientCredentials{
		ID: "ic-0123456789abcdefg", ClientID: "oic-0123456789abcdefg", ClientSecret: []byte(strings.Repeat("A", 43)),
	}}
	defer clear(material.Client.ClientSecret)
	if err := store.CreateCredentials(ctx, material); err != nil {
		t.Fatal(err)
	}
	if err := store.ConfirmCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCredentials(ctx, material); err == nil {
		t.Fatal("the write-only OAuth publisher could update a credential")
	}
	const prefix = "platform-secrets/"
	const secretPath = prefix + "data/prt-iori/cli-oauth/vault/v1/credentials"
	for _, path := range []string{secretPath, prefix + "data/prt-iori/vault-route-body/v1", platformHumanRolePath} {
		if _, err := writerSession.call(ctx, http.MethodGet, path, nil); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("OAuth management unexpectedly read %s: %v", path, err)
		}
	}

	var apiToken struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	payload, _ := json.Marshal(map[string]any{"policies": []string{reader.Name}, "no_default_policy": true, "ttl": "1m"})
	if err := bao.call(ctx, http.MethodPost, "auth/token/create", root, payload, &apiToken); err != nil || apiToken.Auth.Token == "" {
		t.Fatalf("could not authenticate the API's existing Agent policy: %v", err)
	}
	apiSession := platformKubernetesSession{bao: bao, token: apiToken.Auth.Token, until: time.Now().Add(time.Minute)}
	reply, err := apiSession.call(ctx, http.MethodGet, secretPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := reply["data"].(map[string]any)
	if data["binding"] != claim.Binding || data["client_id"] != material.Client.ClientID ||
		data["client_secret"] != string(material.Client.ClientSecret) {
		t.Fatal("API Agent policy did not receive the confirmed credential")
	}
	if _, err := apiSession.call(ctx, http.MethodPost, secretPath, []byte(`{"data":{"value":"forbidden"},"options":{"cas":1}}`)); err == nil ||
		!strings.Contains(err.Error(), "HTTP 403") {
		t.Fatal("the API's Agent policy could write a credential")
	}
}
