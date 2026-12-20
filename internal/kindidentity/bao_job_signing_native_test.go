// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestOpenBaoNativeJobSigningBootstrap(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile kindPKIProfile
		reader  FoundationRole
	}{
		{"base", unifiedKindPKIProfile, nativeJobSigningRole()},
		{"with database", databaseKindPKIProfile, databaseV2MaterialReaders[0].role},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
			kubeReviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
			reviews := new(atomic.Int64)
			private, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			proxy, auditor := FoundationProxyReader().Role, FoundationAuditor()
			roles := []FoundationRole{test.reader, proxy, auditor}
			credentials := make(map[string]databaseDataProbeReviewCredential, len(roles))
			for i, role := range roles {
				uid := kindPKITestID(300 + i)
				jwt := databaseOfferFixtureJWT(t, private, time.Now(), role, role.Audience(), func(claims map[string]any) {
					claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = uid
				})
				credentials[role.Audience()] = databaseDataProbeReviewCredential{jwt: jwt, role: role, uid: uid}
			}
			kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, kubeReviewer, reviews))
			defer kube.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
			inactive, err := installationFoundationPlan(string(ca), test.profile, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, write := range inactive {
				if write.Path == nativeJobSigningRole().Path() || strings.Contains(string(write.Data), nativeJobSigningPath) ||
					strings.Contains(string(write.Data), nativeJobPublicPath) {
					t.Fatal("disabled Job profile created a signing authorization")
				}
			}
			installation, err := installationFoundationPlan(string(ca), test.profile, true)
			if err != nil {
				t.Fatal(err)
			}
			kubeConfig, err := json.Marshal(map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
				"token_reviewer_jwt": kubeReviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(kubeConfig)
			for _, write := range installation {
				switch write.Path {
				case FoundationKubernetesConfigPath:
					write.Data = kubeConfig
				case "sys/auth/" + FoundationAuthMount, "sys/mounts/" + platformsecrets.Mount, FoundationKVConfigPath,
					"sys/policies/acl/" + test.reader.Name, test.reader.Path(), "sys/policies/acl/" + proxy.Name, proxy.Path(),
					"sys/policies/acl/" + auditor.Name, auditor.Path():
				default:
					continue
				}
				if err := bao.call(ctx, http.MethodPost, write.Path, root, write.Data, nil); err != nil {
					t.Fatal(err)
				}
			}
			public, err := bao.initializeNativeJobSigning(ctx, root)
			if err != nil || !validNativeJobSigningPublication(publishedConfigMap{Data: public, Immutable: true}) {
				t.Fatalf("bootstrap did not produce an exact public signing key: %v", err)
			}
			repeat, err := bao.initializeNativeJobSigning(ctx, root)
			if err != nil || !maps.Equal(public, repeat) {
				t.Fatalf("native Job signing key changed on retry: %v", err)
			}
			for _, role := range roles {
				body, err := json.Marshal(map[string]string{"role": role.Name, "jwt": credentials[role.Audience()].jwt})
				if err != nil {
					t.Fatal(err)
				}
				var login struct {
					Auth struct {
						Token string `json:"client_token"`
					} `json:"auth"`
				}
				err = bao.call(ctx, http.MethodPost, "auth/"+FoundationAuthMount+"/login", "", body, &login)
				clear(body)
				if err != nil || login.Auth.Token == "" {
					t.Fatalf("the expected service account could not authenticate: %v", err)
				}
				if err := bao.call(ctx, http.MethodGet, nativeJobSigningPath, login.Auth.Token, nil, nil); (role == test.reader && err != nil) ||
					(role != test.reader && (err == nil || !strings.HasSuffix(err.Error(), "HTTP 403"))) {
					t.Fatalf("unexpected read privilege for %s: %v", role.Name, err)
				}
				if role == auditor {
					data, err := bao.readDatabaseEnrollmentRecord(ctx, login.Auth.Token, nativeJobPublicPath)
					read, invalid := bootstrapMaterialValue(data, validNativeJobSigningPublicKey)
					if err != nil || invalid != nil || read != public[nativeJobSigningPublic] {
						t.Fatalf("the auditor did not read the exact public Job key: %v %v", err, invalid)
					}
				} else if err := bao.call(ctx, http.MethodGet, nativeJobPublicPath, login.Auth.Token, nil, nil); err == nil ||
					!strings.HasSuffix(err.Error(), "HTTP 403") {
					t.Fatalf("unexpected public material authority for %s: %v", role.Name, err)
				}
				for _, denied := range []struct{ method, path string }{
					{http.MethodGet, nativeJobSigningPath + "-other"},
					{http.MethodPost, nativeJobSigningPath},
					{http.MethodPost, nativeJobPublicPath},
					{http.MethodGet, nativeJobPublicPath + "-other"},
					{http.MethodGet, strings.Replace(nativeJobSigningPath, "/data/", "/metadata/", 1)},
				} {
					if err := bao.call(ctx, denied.method, denied.path, login.Auth.Token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
						t.Fatalf("unexpected Job signing authority for %s: %v", role.Name, err)
					}
				}
			}
			if reviews.Load() != int64(len(roles)) {
				t.Fatal("expected Kubernetes TokenReview for all OpenBao logins")
			}
		})
	}
}
