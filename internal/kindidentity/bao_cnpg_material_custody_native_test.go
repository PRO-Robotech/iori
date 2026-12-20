// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCNPGMaterialCustodyRequiresExactKubernetesIdentityAndExpiresNativeKV(t *testing.T) {
	bao, root := startDatabaseEnrollmentBao(t)
	ctx := t.Context()
	const mount = "cnpg-material-custody"
	const auth = "cnpg-material-k8s"
	const maxAge = "5s"
	write := func(path string, body map[string]any) {
		t.Helper()
		if err := bao.writeKindPKI(ctx, root, path, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	write("sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	write(mount+"/config", map[string]any{"cas_required": true, "max_versions": 1, "delete_version_after": maxAge})
	write("sys/auth/"+auth, map[string]any{"type": "kubernetes"})
	inventory, err := bao.readDatabaseEnrollmentRecord(ctx, root, "sys/auth")
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := inventory[auth+"/"].(map[string]any)
	accessor := databaseEnrollmentMountAccessor(entry, "kubernetes", "auth_kubernetes_")
	if accessor == "" {
		t.Fatal("Kubernetes login mount has no verified alias accessor")
	}
	capture := FoundationRole{Name: "capture-only", ServiceAccount: "iori-cnpg-qualification-capture", Namespace: "prt-cnpg"}
	controller := FoundationRole{Name: "read-only", ServiceAccount: "iori-controller", Namespace: "prt-iori"}
	captureUID, controllerUID, replacementUID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	sibling := controller
	sibling.ServiceAccount = "iori-proxy"
	const readAudience = "iori://kind/cnpg-material-recipient"
	const writeAudience = "iori://kind/cnpg-material-capture"
	reviewer := databaseEnrollmentFixtureJWT(t, "custody-test.kubernetes")
	type actor struct{ jwt, audience, name, uid string }
	makeActor := func(who FoundationRole, aud, uid string) actor {
		return actor{jwt: cnpgCustodyFixtureJWT(t, who, aud, uid), audience: aud, uid: uid,
			name: "system:serviceaccount:" + who.Namespace + ":" + who.ServiceAccount}
	}
	signer := makeActor(capture, writeAudience, captureUID)
	recipient := makeActor(controller, readAudience, controllerUID)
	redirect := makeActor(sibling, readAudience, uuid.NewString())
	replacement := makeActor(controller, readAudience, replacementUID)
	var reviews atomic.Int64
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var req struct {
			Spec struct {
				Token     string
				Audiences []string
			}
		}
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer "+reviewer || json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		status := map[string]any{"authenticated": false}
		for _, subject := range []actor{signer, recipient, redirect, replacement} {
			if req.Spec.Token == subject.jwt && len(req.Spec.Audiences) == 1 && req.Spec.Audiences[0] == subject.audience {
				status = map[string]any{"authenticated": true, "audiences": req.Spec.Audiences, "user": map[string]string{
					"username": subject.name, "uid": subject.uid,
				}}
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "TokenReview", "apiVersion": "authentication.k8s.io/v1", "status": status})
	}))
	defer kube.Close()
	write("auth/"+auth+"/config", map[string]any{"kubernetes_host": kube.URL,
		"kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true})

	claim := uuid.NewString()
	base := mount + "/data/receivers/"
	path := base + controllerUID + "/" + claim
	alternate := base + controllerUID + "/" + uuid.NewString()
	template := base + "{{identity.entity.aliases." + accessor + ".name}}/" + claim
	installRole := func(who FoundationRole, audience, path, capability string, uses int) {
		rule := map[string]any{"capabilities": []string{capability}}
		if capability == "read" {
			rule["required_parameters"] = []string{"version"}
			rule["allowed_parameters"] = map[string][]string{"version": {"1"}}
		}
		policy, err := json.Marshal(map[string]any{"path": map[string]any{path: rule}})
		if err != nil {
			t.Fatal(err)
		}
		write("sys/policies/acl/"+who.Name, map[string]any{"policy": string(policy)})
		write("auth/"+auth+"/role/"+who.Name, map[string]any{
			"bound_service_account_names": []string{who.ServiceAccount}, "bound_service_account_namespaces": []string{who.Namespace},
			"audience": audience, "alias_name_source": "serviceaccount_uid", "token_policies": []string{who.Name},
			"token_type": "service", "token_no_default_policy": true, "token_num_uses": uses,
			"token_ttl": maxAge, "token_max_ttl": maxAge, "token_explicit_max_ttl": maxAge,
		})
	}
	installRole(capture, writeAudience, path, "create", 1)
	login := func(who FoundationRole, subject actor) (string, error) {
		raw, err := json.Marshal(map[string]string{"role": who.Name, "jwt": subject.jwt})
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Auth struct {
				Token string `json:"client_token"`
				TTL   int    `json:"lease_duration"`
			}
		}
		err = bao.call(ctx, http.MethodPost, "auth/"+auth+"/login", "", raw, &out)
		if err == nil && (out.Auth.Token == "" || out.Auth.Token == root || out.Auth.TTL < 1 || out.Auth.TTL > 5) {
			t.Fatal("login exceeded the exact custody horizon")
		}
		return out.Auth.Token, err
	}
	mustLogin := func(who FoundationRole, subject actor) string {
		t.Helper()
		before := reviews.Load()
		token, err := login(who, subject)
		if err != nil || reviews.Load() != before+1 {
			t.Fatalf("login did not receive one exact TokenReview: %v", err)
		}
		return token
	}
	expectCode := func(method, path, token string, body []byte, code int) {
		t.Helper()
		err := bao.call(ctx, method, path, token, body, nil)
		if err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("HTTP %d", code)) {
			t.Fatalf("%s did not return HTTP %d: %v", method, code, err)
		}
	}
	if _, err := login(controller, recipient); err == nil {
		t.Fatal("the receiving role existed before a confirmed stage")
	}
	depositor := mustLogin(capture, signer)
	value := []byte(`{"options":{"cas":0},"data":{"fixture":"temporary-test-only"}}`)
	deadline := time.Now().Add(8 * time.Second)
	if err := bao.call(ctx, http.MethodPost, path, depositor, value, nil); err != nil {
		t.Fatal(err)
	}
	deposited := time.Now()
	metadataPath := strings.Replace(path, "/data/", "/metadata/", 1)
	deleteAt := confirmCNPGCustodyFixtureDeadline(t, bao, root, metadataPath, deadline)
	if !deleteAt.After(deposited.Add(time.Second)) {
		t.Fatal("native stage did not keep a useful recovery interval")
	}
	installRole(controller, readAudience, template, "read", 1)
	if _, err := login(controller, redirect); err == nil {
		t.Fatal("neighboring ServiceAccount assumed the recipient identity")
	}
	expectCode(http.MethodGet, path, mustLogin(capture, signer), nil, http.StatusForbidden)
	expectCode(http.MethodPost, alternate, mustLogin(capture, signer), value, http.StatusForbidden)
	expectCode(http.MethodPost, path, mustLogin(capture, signer), value, http.StatusForbidden)
	expectCode(http.MethodPost, path, mustLogin(capture, signer), []byte(`{"options":{"cas":1},"data":{"fixture":"overwrite"}}`), http.StatusForbidden)
	expectCode(http.MethodGet, path+"?version=1", mustLogin(controller, replacement), nil, http.StatusForbidden)
	expectCode(http.MethodGet, alternate+"?version=1", mustLogin(controller, recipient), nil, http.StatusForbidden)
	expectCode(http.MethodGet, path+"?version=2", mustLogin(controller, recipient), nil, http.StatusForbidden)
	read := mustLogin(controller, recipient)
	var stored struct {
		Data struct {
			Data map[string]string
		}
	}
	if err := bao.call(ctx, http.MethodGet, path+"?version=1", read, nil, &stored); err != nil ||
		stored.Data.Data["fixture"] != "temporary-test-only" {
		t.Fatalf("recipient could not recover the intact temporary version: %v", err)
	}
	expectCode(http.MethodGet, path+"?version=1", read, nil, http.StatusForbidden)
	delay := time.NewTimer(time.Until(deleteAt.Add(100 * time.Millisecond)))
	defer delay.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-delay.C:
	}
	expectCode(http.MethodGet, path+"?version=1", mustLogin(controller, recipient), nil, http.StatusNotFound)
	expectCode(http.MethodPost, path, mustLogin(capture, signer), value, http.StatusForbidden)

	// A temporary authority can revoke this exact path without retrieving the
	// staged secret or touching another claim, including before token expiry.
	claim = uuid.NewString()
	key := "receivers/" + controllerUID + "/" + claim
	path = mount + "/data/" + key
	destroyPath := mount + "/destroy/" + key
	createRevocable, readRevocable, revoke := capture, controller, capture
	createRevocable.Name, readRevocable.Name, revoke.Name = "capture-revocable", "read-revocable", "revoke-only"
	installRole(createRevocable, writeAudience, path, "create", 1)
	installRole(revoke, writeAudience, destroyPath, "update", 1)
	if err := bao.call(ctx, http.MethodPost, path, mustLogin(createRevocable, signer), value, nil); err != nil {
		t.Fatal(err)
	}
	confirmCNPGCustodyFixtureDeadline(t, bao, root, mount+"/metadata/"+key, time.Now().Add(8*time.Second))
	installRole(readRevocable, readAudience, base+"{{identity.entity.aliases."+accessor+".name}}/"+claim, "read", 1)
	read = mustLogin(readRevocable, recipient)
	expectCode(http.MethodGet, path, mustLogin(revoke, signer), nil, http.StatusForbidden)
	destroy := []byte(`{"versions":[1]}`)
	expectCode(http.MethodPost, mount+"/destroy/receivers/"+controllerUID+"/"+uuid.NewString(), mustLogin(revoke, signer), destroy, http.StatusForbidden)
	if err := bao.call(ctx, http.MethodPost, destroyPath, mustLogin(revoke, signer), destroy, nil); err != nil {
		t.Fatal(err)
	}
	expectCode(http.MethodGet, path+"?version=1", read, nil, http.StatusNotFound)
	expectCode(http.MethodPost, path, mustLogin(createRevocable, signer), value, http.StatusForbidden)
}

func confirmCNPGCustodyFixtureDeadline(t *testing.T, bao baoClient, token, path string, deadline time.Time) time.Time {
	t.Helper()
	var out struct {
		Data struct {
			CurrentVersion int `json:"current_version"`
			Versions       map[string]struct {
				DeletionTime time.Time `json:"deletion_time"`
				Destroyed    bool
			}
		}
	}
	if err := bao.call(t.Context(), http.MethodGet, path, token, nil, &out); err != nil {
		t.Fatal(err)
	}
	value := out.Data.Versions["1"]
	if out.Data.CurrentVersion != 1 || len(out.Data.Versions) != 1 || value.Destroyed ||
		!time.Now().Before(value.DeletionTime) || value.DeletionTime.After(deadline) {
		t.Fatal("native custody metadata exceeded the original claim deadline")
	}
	return value.DeletionTime
}

func cnpgCustodyFixtureJWT(t *testing.T, actor FoundationRole, audience, uid string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": "https://fixture.kubernetes", "aud": []string{audience},
		"sub": "system:serviceaccount:" + actor.Namespace + ":" + actor.ServiceAccount,
		"iat": now, "nbf": now, "exp": now + 600,
		"kubernetes.io": map[string]any{"namespace": actor.Namespace, "serviceaccount": map[string]string{"name": actor.ServiceAccount, "uid": uid},
			"pod": map[string]string{"name": actor.ServiceAccount + "-0", "uid": uuid.NewString()}},
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}
