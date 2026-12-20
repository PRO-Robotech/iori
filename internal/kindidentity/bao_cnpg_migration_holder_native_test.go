// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestCNPGMigrationTimedHolderOpenBao(t *testing.T) {
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	holderUID, replacementUID := uuid.NewString(), uuid.NewString()
	holder := FoundationRole{ServiceAccount: dbordereffect.CNPGMigrationHolderAccount, Namespace: dbordereffect.CNPGMigrationHolderNamespace}
	kubeJWT := databaseEnrollmentFixtureJWT(t, "reviewer")
	projected := map[string]databaseDataProbeReviewCredential{}
	holderJWT := map[string]string{}
	for _, uid := range []string{holderUID, replacementUID} {
		jwt := holderMigrationTestJWT(t, holder, dbordereffect.CNPGMigrationHolderAudience, uid)
		holderJWT[uid] = jwt
		projected[jwt] = databaseDataProbeReviewCredential{jwt: jwt, role: holder, uid: uid}
	}
	platform := map[string]databaseDataProbeReviewCredential{}
	for _, name := range []string{CNPGMigrationStageReaderRole, CNPGMigrationStageIssuerRole, CNPGMigrationHolderReaderRole, CNPGMigrationHolderWriterRole} {
		actor := cnpgMigrationStageActor(name)
		jwt := holderMigrationTestJWT(t, actor, actor.Audience(), fixtureControllerUID)
		platform[name] = databaseDataProbeReviewCredential{jwt: jwt, role: actor, uid: fixtureControllerUID}
		projected[jwt] = platform[name]
	}
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Spec struct {
				Token     string
				Audiences []string
			}
		}
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer "+kubeJWT || json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		actor := projected[request.Spec.Token]
		status := map[string]any{"authenticated": false}
		audience := actor.role.Audience()
		if actor.role.ServiceAccount == holder.ServiceAccount {
			audience = dbordereffect.CNPGMigrationHolderAudience
		}
		if actor.uid != "" && len(request.Spec.Audiences) == 1 && request.Spec.Audiences[0] == audience {
			status = map[string]any{"authenticated": true, "audiences": request.Spec.Audiences, "user": map[string]string{
				"username": "system:serviceaccount:" + actor.role.Namespace + ":" + actor.role.ServiceAccount, "uid": actor.uid,
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "TokenReview", "apiVersion": "authentication.k8s.io/v1", "status": status})
	}))
	defer kube.Close()
	config := map[string]any{"kubernetes_host": kube.URL,
		"kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": kubeJWT, "disable_local_ca_jwt": true, "disable_iss_validation": true}
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, config); err != nil {
		t.Fatal(err)
	}
	if err := bao.configureCNPGMigrationStage(ctx, root, config); err != nil {
		t.Fatal(err)
	}
	if err := bao.configureCNPGMigrationHolder(ctx, root, config); err != nil {
		t.Fatal(err)
	}
	response, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	pin := sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("OpenBao test TLS trust unavailable")
	}
	reserved := cnpgMigrationNativeLease(t)
	current := reserved
	wal := true
	vault := vaultkv.Endpoint{Origin: bao.origin, Namespace: CNPGMigrationStageVaultNamespace,
		KVMount: dbordereffect.CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth}
	issuer, err := dbordereffect.NewCNPGMigrationStageIssuer(dbordereffect.CNPGMigrationStageIssuerConfig{
		InstallationID: reserved.Request.Job.InstallationID, Vault: vault, RootCAs: roots,
		ServerSPKISHA256: pin, Timeout: 3 * time.Second,
		ReadLease: func(_ context.Context, request dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
			if !wal {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
			}
			if request != current.Request {
				return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
			}
			return current, nil
		},
		Credentials: func(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim, method, path string) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			name, _, err := dbordereffect.CNPGMigrationStagePolicy(claim)
			if err != nil {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, err
			}
			mount, actor := cnpgMigrationStageAuthPrefix, CNPGMigrationStageIssuerRole
			if method == http.MethodGet {
				actor = CNPGMigrationStageReaderRole
			}
			if migrationHolderControlPath(claim, method, path) {
				mount, actor = cnpgMigrationHolderMgmtPrefix, CNPGMigrationHolderWriterRole
				if method == http.MethodGet {
					actor = CNPGMigrationHolderReaderRole
				}
			} else if !migrationStageControlPath(name, method, path) {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			projection := platform[actor]
			token, until, err := bao.loginDatabaseEnrollmentService(ctx, mount, projection.jwt, projection.uid, projection.role, 0)
			if err != nil || token == root {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrUnavailable
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: token, Path: path,
				Namespace: claim.Namespace, ExpiresAt: until}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer issuer.Close()
	var actions []string
	stage, err := dbordereffect.NewCNPGMigrationOpenBaoStage(dbordereffect.CNPGMigrationOpenBaoStageConfig{
		Vault: vault, RootCAs: roots, ServerSPKISHA256: pin, Timeout: 3 * time.Second, RecipientUID: holderUID,
		Issue: func(ctx context.Context, claim dbordereffect.CNPGMigrationStageClaim) (dbordereffect.CNPGMigrationStageGrant, error) {
			grant, err := issuer.Issue(ctx, claim)
			actions = append(actions, string(claim.Action)+": "+fmt.Sprint(err))
			return grant, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	if err := issuer.EnsureHolderRead(ctx, reserved, holderUID); err == nil {
		t.Fatal("issued holder access to an unstaged value")
	}
	password, err := stage.Stage(ctx, reserved)
	if err != nil {
		t.Fatalf("timed stage failed: %v (%v)", err, actions)
	}
	defer clear(password)
	wal = false
	if err := issuer.EnsureHolderRead(ctx, reserved, holderUID); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("holder grant did not require the live WAL record", err)
	}
	wal = true
	wrong := reserved
	wrong.Request.Key.JobUID = uuid.NewString()
	if err := issuer.EnsureHolderRead(ctx, wrong, holderUID); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("replaced Job was eligible for the holder grant", err)
	}
	if err := issuer.EnsureHolderRead(ctx, reserved, holderUID); err != nil {
		t.Fatal("holder role did not observe an expiring version", err)
	}
	path, err := dbordereffect.CNPGMigrationStageRecipientPath(reserved, dbordereffect.CNPGMigrationStageRead, holderUID)
	if err != nil {
		t.Fatal(err)
	}
	role, err := dbordereffect.CNPGMigrationHolderRole(dbordereffect.CNPGMigrationStageClaim{
		Record: reserved, Action: dbordereffect.CNPGMigrationStageRead, Namespace: vault.Namespace, Path: path, RecipientUID: holderUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	holder.Name = role
	login := func(uid string) (string, time.Time, error) {
		if jwt := holderJWT[uid]; jwt != "" {
			mount := vault.Namespace + "/auth/" + dbordereffect.CNPGMigrationHolderAuthMount
			return bao.loginDatabaseEnrollmentService(ctx, mount, jwt, uid, holder, 1)
		}
		t.Fatal("unexpected test UID")
		return "", time.Time{}, dborderowner.ErrDenied
	}
	read, closeRead, err := dbordereffect.OpenCNPGMigrationStagedPasswordReader(dbordereffect.CNPGMigrationOpenBaoStageConfig{
		Vault: vault, RootCAs: roots, ServerSPKISHA256: pin, Timeout: 3 * time.Second, RecipientUID: holderUID,
		Issue: func(_ context.Context, claim dbordereffect.CNPGMigrationStageClaim) (dbordereffect.CNPGMigrationStageGrant, error) {
			token, until, err := login(holderUID)
			return dbordereffect.CNPGMigrationStageGrant{Claim: claim, Token: token, ExpiresAt: until}, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeRead()
	got, err := read(ctx, reserved)
	equal := bytes.Equal(got, password)
	clear(got)
	if err != nil || !equal {
		t.Fatal("holder did not recover the original version", err)
	}
	neighborToken, _, err := login(replacementUID)
	if err != nil {
		t.Fatal("expected replacement login with a different UID alias", err)
	}
	readPath := vault.Namespace + "/" + path + "?version=1"
	if err := bao.call(ctx, http.MethodGet, readPath, neighborToken, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatal("same-name ServiceAccount replacement read the staged password", err)
	}
	create, err := issuer.Issue(ctx, dbordereffect.CNPGMigrationStageClaim{Record: reserved, Action: dbordereffect.CNPGMigrationStageCreate,
		Namespace: vault.Namespace, Path: path, RecipientUID: holderUID})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, vault.Namespace+"/"+path, create.Token, []byte(`{"options":{"cas":"1"},"data":{"password":"overwrite"}}`), nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatal("native timed stage credential could alter an existing version", err)
	}
	token, _, err := login(holderUID)
	if err != nil {
		t.Fatal(err)
	}
	current.Phase, current.Version = dbordereffect.CNPGMigrationClosing, reserved.Version+1
	if err := stage.Destroy(ctx, current); err != nil {
		t.Fatal("failed to destroy timed stage", err)
	}
	if err := bao.call(ctx, http.MethodGet, readPath, token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 404") {
		t.Fatal("a token from before revocation could still obtain the password", err)
	}
}

func holderMigrationTestJWT(t *testing.T, actor FoundationRole, audience, uid string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": kubernetesIssuer, "aud": []string{audience},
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
