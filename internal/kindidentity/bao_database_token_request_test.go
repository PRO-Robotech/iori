// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	databaseTokenTestPod    = "openbao-platform-controller-668444df68-2gx9k"
	databaseTokenTestPodUID = "b1b87886-80bd-4ff8-b423-1cadb755cfc0"
	databaseTokenTestSAUID  = "1d4e90bf-6b3e-4799-a734-6821dd5eb872"
	databaseTokenTestJTI    = "861dfcd6-0c97-45ca-960e-1d88b264ed73"
)

func TestBaoDatabaseEnrollmentTokenSource(t *testing.T) {
	desired, anchors := databaseTokenTestEnrollment(t)
	plan, err := PlanDatabaseEnrollmentDelegation(desired, anchors)
	if err != nil {
		t.Fatal(err)
	}
	controller := FoundationAuditor()
	policyAudience := (FoundationRole{Name: DatabaseEnrollmentPolicyIssuerRole}).Audience()
	roleAudience := (FoundationRole{Name: DatabaseEnrollmentRoleIssuerRole}).Audience()
	apiCredential := databaseTokenTestJWT(t, time.Now(), kubernetesIssuer, nil)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		var body databaseTokenRequest
		if req.Method != http.MethodPost || req.URL.RequestURI() != "/api/v1/namespaces/"+controller.Namespace+"/serviceaccounts/"+controller.ServiceAccount+"/token" ||
			req.Header.Get("Authorization") != "Bearer "+apiCredential || json.NewDecoder(req.Body).Decode(&body) != nil ||
			body.Version != databaseTokenRequestVersion || body.Kind != "TokenRequest" || body.Spec.Expiration != 600 ||
			body.Spec.Pod != (databaseTokenBinding{Version: "v1", Kind: "Pod", Name: databaseTokenTestPod, UID: databaseTokenTestPodUID}) ||
			(!slices.Equal(body.Spec.Audiences, []string{plan.Reader.Audience}) && !slices.Equal(body.Spec.Audiences, []string{plan.Writer.Audience})) {
			t.Error("TokenRequest changed the installed identity, audience or lifetime")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		token := databaseTokenTestJWT(t, now, body.Spec.Audiences[0], nil)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(struct {
			databaseTokenRequest
			Status map[string]any `json:"status"`
		}{body, map[string]any{"token": token, "expirationTimestamp": now.Add(10 * time.Minute)}})
	}))
	defer server.Close()
	config := databaseTokenTestConfig(t, server)
	policyCredential := databaseTokenTestJWT(t, time.Now(), policyAudience, nil)
	roleCredential := databaseTokenTestJWT(t, time.Now(), roleAudience, nil)
	writeDatabaseTokenFixture(t, config.KubernetesTokenPath, apiCredential)
	writeDatabaseTokenFixture(t, config.PolicyIssuerTokenPath, policyCredential)
	writeDatabaseTokenFixture(t, config.RoleIssuerTokenPath, roleCredential)
	source, err := NewBaoDatabaseEnrollmentTokenSource(config)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	var confirmed int
	valid := true
	get, err := source.ForEnrollment(DatabaseEnrollmentReconcileConfig{
		Anchors: anchors,
		Confirm: func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
			confirmed++
			now := time.Now()
			if !valid || scope != desired.Scope || generation != desired.Generation {
				return DatabaseEnrollmentConfirmation{}, nil
			}
			return DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: generation, AssignmentID: "assignment",
				AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3, ObservedAt: now, ValidUntil: now.Add(time.Minute)}, nil
		},
	}, desired)
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	before := DatabaseEnrollmentConfirmation{Scope: desired.Scope, EnrollmentGeneration: desired.Generation, AssignmentID: "assignment",
		AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3}
	for _, item := range []struct{ role, audience, want string }{
		{DatabaseEnrollmentPolicyIssuerRole, policyAudience, policyCredential},
		{DatabaseEnrollmentRoleIssuerRole, roleAudience, roleCredential},
	} {
		if got, _, err := get(ctx, item.role, item.audience, before); got != item.want || err != nil {
			t.Fatalf("projected issuer JWT unavailable: %v", err)
		}
	}
	rotated := databaseTokenTestJWT(t, time.Now(), policyAudience, func(claims map[string]any) {
		claims["jti"] = "df9828bb-47f0-4492-a2bf-3a843bfbe200"
	})
	writeDatabaseTokenFixture(t, config.PolicyIssuerTokenPath, rotated)
	if got, _, err := get(ctx, DatabaseEnrollmentPolicyIssuerRole, policyAudience, before); got != rotated || err != nil {
		t.Fatalf("issuer JWT rotation was missed: %v", err)
	}
	writeDatabaseTokenFixture(t, config.PolicyIssuerTokenPath, roleCredential)
	if got, _, err := get(ctx, DatabaseEnrollmentPolicyIssuerRole, policyAudience, before); got != "" || err == nil || strings.Contains(err.Error(), roleCredential) {
		t.Fatal("issuer JWT with the other projected audience was accepted or exposed")
	}
	foreign := "iori-db-enroll-00000000000000000000000000000000-r"
	for _, item := range []struct{ role, audience string }{
		{foreign, "iori://kind/" + foreign},
		{plan.Reader.Name, plan.Writer.Audience},
		{plan.Writer.Name, kubernetesIssuer},
		{DatabaseEnrollmentPolicyIssuerRole, roleAudience},
	} {
		if got, _, err := get(ctx, item.role, item.audience, before); got != "" || err == nil {
			t.Fatalf("unauthorized audience for role %q was accepted", item.role)
		}
	}
	if requests.Load() != 0 || confirmed != 4 {
		t.Fatal("issuer credential or rejected audience dispatched a TokenRequest, or rejection missed the audience check")
	}
	for _, role := range []DatabaseEnrollmentKubernetesRole{plan.Reader, plan.Writer} {
		if got, until, err := get(ctx, role.Name, role.Audience, before); got == "" || err != nil || !time.Now().Before(until) {
			t.Fatalf("planned Kubernetes JWT unavailable: %v", err)
		}
	}
	writeDatabaseTokenFixture(t, config.KubernetesTokenPath, roleCredential)
	if got, _, err := get(ctx, plan.Reader.Name, plan.Reader.Audience, before); got != "" || err == nil || requests.Load() != 2 {
		t.Fatal("a projected issuer JWT was sent to the Kubernetes API")
	}
	writeDatabaseTokenFixture(t, config.KubernetesTokenPath, apiCredential)
	valid = false
	if got, _, err := get(ctx, plan.Reader.Name, plan.Reader.Audience, before); got != "" || err == nil || requests.Load() != 2 {
		t.Fatal("TokenRequest ran without a current Environment and assignment confirmation")
	}
}

func TestBaoDatabaseEnrollmentTokenSourceRejectsInvalidResponse(t *testing.T) {
	const audience = "iori://kind/iori-db-enroll-00000000000000000000000000000000-r"
	for _, mode := range []string{"redirect", "wrong response Pod UID", "extra audience", "wrong JWT Pod UID", "wrong JWT issuer", "long JWT", "wrong JWT SA UID", "duplicate status"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if mode == "redirect" {
					http.Redirect(w, req, "/foreign", http.StatusFound)
					return
				}
				var body databaseTokenRequest
				if json.NewDecoder(req.Body).Decode(&body) != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if mode == "wrong response Pod UID" {
					body.Spec.Pod.UID = databaseTokenTestSAUID
				}
				now := time.Now().UTC().Truncate(time.Second)
				token := databaseTokenTestJWT(t, now, audience, func(claims map[string]any) {
					native := claims["kubernetes.io"].(map[string]any)
					switch mode {
					case "extra audience":
						claims["aud"] = []string{audience, kubernetesIssuer}
					case "wrong JWT Pod UID":
						native["pod"].(map[string]string)["uid"] = databaseTokenTestSAUID
					case "wrong JWT issuer":
						claims["iss"] = "https://foreign.example"
					case "long JWT":
						claims["exp"] = now.Add(11 * time.Minute).Unix()
					case "wrong JWT SA UID":
						native["serviceaccount"].(map[string]string)["uid"] = databaseTokenTestPodUID
					}
				})
				response, _ := json.Marshal(struct {
					databaseTokenRequest
					Status map[string]any `json:"status"`
				}{body, map[string]any{"token": token, "expirationTimestamp": now.Add(10 * time.Minute)}})
				if mode == "duplicate status" {
					response = append([]byte(`{"status":{},`), response[1:]...)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(response)
			}))
			defer server.Close()
			config := databaseTokenTestConfig(t, server)
			secret := databaseTokenTestJWT(t, time.Now(), kubernetesIssuer, nil)
			writeDatabaseTokenFixture(t, config.KubernetesTokenPath, secret)
			source, err := NewBaoDatabaseEnrollmentTokenSource(config)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			if got, _, err := source.issue(t.Context(), audience); got != "" || err == nil || strings.Contains(err.Error(), secret) || calls.Load() != 1 {
				t.Fatal("an invalid or redirected TokenRequest returned or disclosed a credential")
			}
		})
	}
}

func databaseTokenTestConfig(t *testing.T, server *httptest.Server) BaoDatabaseEnrollmentTokenSourceConfig {
	t.Helper()
	dir := t.TempDir()
	return BaoDatabaseEnrollmentTokenSourceConfig{KubernetesOrigin: server.URL,
		KubernetesCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
		PodName:      databaseTokenTestPod, PodUID: databaseTokenTestPodUID,
		KubernetesTokenPath: filepath.Join(dir, "api"), PolicyIssuerTokenPath: filepath.Join(dir, "policy"), RoleIssuerTokenPath: filepath.Join(dir, "role")}
}

func writeDatabaseTokenFixture(t *testing.T, path, token string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
}

func databaseTokenTestJWT(t *testing.T, now time.Time, audience string, change func(map[string]any)) string {
	t.Helper()
	controller := FoundationAuditor()
	claims := map[string]any{
		"iss": kubernetesIssuer, "sub": "system:serviceaccount:" + controller.Namespace + ":" + controller.ServiceAccount,
		"aud": []string{audience}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "jti": databaseTokenTestJTI,
		"kubernetes.io": map[string]any{
			"namespace": controller.Namespace, "serviceaccount": map[string]string{"name": controller.ServiceAccount, "uid": databaseTokenTestSAUID},
			"pod": map[string]string{"name": databaseTokenTestPod, "uid": databaseTokenTestPodUID},
		},
	}
	if change != nil {
		change(claims)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Error(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(raw) + ".c2ln"
}

func databaseTokenTestEnrollment(t *testing.T) (DatabaseEnrollmentDesired, map[string]string) {
	t.Helper()
	desired := DatabaseEnrollmentDesired{Scope: dborderowner.Scope{InstallationID: "fixture", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}, Generation: "12ab5c4d-11c5-4044-b52e-a192ddd81d57"}
	names, err := dbordereffect.DatabaseEnrollmentNames(desired.Scope, desired.Generation)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootKey, issuerKey := kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, 24*time.Hour, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind "+kindD5BindingClientCA+" CA", 2, 0, now, time.Hour, issuerKey, root, rootKey)
	for i, leaf := range []struct {
		suffix string
		pem    *string
	}{
		{"", &desired.Certificates.Provisioner}, {"-auth", &desired.Certificates.AuthMountRead},
		{"-role", &desired.Certificates.RoleRead}, {"-policy", &desired.Certificates.PolicyRead},
		{"-lookup", &desired.Certificates.AccessorLookup}, {"-binding", &desired.Certificates.BindingMountRead},
	} {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 3)), Subject: pkix.Name{CommonName: names.Provisioner + leaf.suffix},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		key := kindPKITestKey(t)
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		*leaf.pem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return desired, map[string]string{"root.crt": kindPKIPublicPEM(root), kindD5BindingClientCA + ".ca.crt": kindPKIPublicPEM(issuer)}
}
