//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/testfs"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	fixtureRouteAccessor = "auth_kubernetes_ab1234cd"
	fixtureRouteSuffix   = "prt-envoy.svc.cluster.local"
	fixtureRouteOrigin   = "https://openbao.prt-openbao.svc.cluster.local:8200"
)

type routeIssuerFixture struct {
	owner                   *ManagedHTTPSIssuerOwner
	route                   *kubeobserve.ManagedHTTPSRoute
	volume                  string
	credential              string
	kube, bao               map[string]map[string]any
	kubeWrites, baoWrites   int
	kubeDeletes, baoDeletes []string
	loseIssuerResponse      bool
	loseDeleteResponse      bool
}

func newRouteIssuerFixture(t *testing.T) *routeIssuerFixture {
	t.Helper()
	root, child, _ := routeIssuerTestCAs(t, "."+fixtureRouteSuffix)
	policies, err := routeIssuerPolicies(fixtureRouteAccessor, fixtureRouteSuffix, kindPKITestID(7))
	if err != nil {
		t.Fatal(err)
	}
	const account = "acc0123456789abcdefg"
	const env = "ien-0123456789abcdefg"
	const app = "iap-0123456789abcdefg"
	profile := kubeobserve.ManagedHTTPSProfile{
		InstallationID: "installation", ClusterID: "cluster", EnvoyNamespace: "prt-envoy", ClusterDomain: "cluster.local",
		ControllerName: "gateway.envoyproxy.io/prt-envoy", GatewayClass: kubeobserve.RouteReferenceObject{Name: "envoy", UID: kindPKITestID(1)},
		CertificateRequester: kubeobserve.RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: kindPKITestID(2)},
		VaultOrigin:          fixtureRouteOrigin, VaultPKIMount: kubeobserve.ManagedHTTPSVaultPKIMount, VaultAuthMount: kubeobserve.ManagedHTTPSVaultAuthMount,
	}
	deployment := workloadfence.Object{ClusterID: profile.ClusterID, Namespace: account, Name: env, NamespaceUID: kindPKITestID(3), UID: kindPKITestID(4)}
	route, err := kubeobserve.PlanManagedHTTPSRoute(profile, kubeobserve.ManagedHTTPSTarget{
		Address:     kubeobserve.RouteReferenceAddress{AccountID: account, ProjectID: "project", ApplicationID: app, EnvironmentID: env},
		ComponentID: "app", Deployment: deployment, ServiceAccountUID: kubeobserve.UID(kindPKITestID(5)),
		Selector: map[string]string{"iori.pro-robotech.io/environment-id": env}, Port: 8080, ProbePath: "/ready",
	})
	if err != nil {
		t.Fatal(err)
	}
	volume := testfs.PrivateDir(t)
	directory := filepath.Join(volume, "journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenManagedHTTPSIssuerJournal(directory, "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(root)
	payload, err := json.Marshal(map[string]any{
		"sub": "system:serviceaccount:prt-openbao:" + ManagedHTTPSIssuerOwnerRole,
		"kubernetes.io": map[string]any{
			"namespace": "prt-openbao", "serviceaccount": map[string]string{"name": ManagedHTTPSIssuerOwnerRole, "uid": kindPKITestID(20)},
			"pod": map[string]string{"name": "issuer-owner", "uid": kindPKITestID(21)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	credential := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
	owner, err := NewManagedHTTPSIssuerOwner(ManagedHTTPSIssuerOwnerConfig{
		Kubernetes: kubeobserve.RouteReferenceReaderConfig{Origin: "https://kubernetes.default.svc", RootCAs: pool, Timeout: time.Second,
			Credentials: func(context.Context) (string, error) { return credential, nil }},
		VaultOrigin: fixtureRouteOrigin, ClusterID: profile.ClusterID, Journal: journal,
		VaultReaderTokenFile: filepath.Join(directory, "reader.jwt"), VaultWriterTokenFile: filepath.Join(directory, "writer.jwt"),
		VaultCA: []byte(kindPKIPublicPEM(root)), SigningRoot: []byte(kindPKIPublicPEM(root)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	f := &routeIssuerFixture{owner: owner, route: route, volume: volume, credential: credential, kube: make(map[string]map[string]any), bao: make(map[string]map[string]any)}
	for _, parent := range []struct{ path, version, kind, ns, name, uid string }{
		{"/api/v1/namespaces/" + account, "v1", "Namespace", "", account, deployment.NamespaceUID},
		{"/apis/apps/v1/namespaces/" + account + "/deployments/" + env, "apps/v1", "Deployment", account, env, deployment.UID},
		{"/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager", "v1", "ServiceAccount", "prt-cert-manager", "cert-manager", profile.CertificateRequester.UID},
	} {
		f.kube[parent.path] = map[string]any{"apiVersion": parent.version, "kind": parent.kind,
			"metadata": map[string]any{"name": parent.name, "namespace": parent.ns, "uid": parent.uid, "resourceVersion": "1"},
			"status":   map[string]any{"phase": "Active"},
		}
	}
	f.bao[managedHTTPSIssuerPath] = map[string]any{"certificate": kindPKIPublicPEM(child),
		"ca_chain": []string{kindPKIPublicPEM(child), kindPKIPublicPEM(root)}, "issuer_id": kindPKITestID(7)}
	for key, policy := range policies {
		f.bao[managedHTTPSPolicyPrefix+key] = map[string]any{"policy": policy}
	}
	owner.kubernetes.client.Transport = issuerTestTransport(func(w http.ResponseWriter, r *http.Request) { f.kubernetes(t, w, r) })
	owner.reader.login = func(context.Context) (string, time.Time, error) { return "hvb.read", time.Now().Add(time.Minute), nil }
	owner.writer.login = func(context.Context) (string, time.Time, error) { return "hvb.write", time.Now().Add(time.Minute), nil }
	owner.reader.bao.http.Transport = issuerTestTransport(func(w http.ResponseWriter, r *http.Request) {
		f.openBao(t, r.Header.Get("X-Vault-Token") == "hvb.write", w, r)
	})
	return f
}

type issuerTestTransport http.HandlerFunc

func (transport issuerTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	transport(w, r)
	result := w.Result()
	result.Request = r
	return result, nil
}

func (f *routeIssuerFixture) kubernetes(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.URL.Scheme != "https" || r.URL.Host != "kubernetes.default.svc" || r.Header.Get("Authorization") != "Bearer "+f.credential {
		t.Error("Kubernetes request escaped the pinned origin or projected credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		if value, exists := f.kube[r.URL.Path]; exists {
			_ = json.NewEncoder(w).Encode(value)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	if r.Method == http.MethodDelete {
		var body struct {
			Preconditions struct{ UID, ResourceVersion string }
		}
		meta, _ := f.kube[r.URL.Path]["metadata"].(map[string]any)
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Preconditions.UID == "" || meta["uid"] != body.Preconditions.UID ||
			meta["resourceVersion"] != body.Preconditions.ResourceVersion {
			t.Error("retirement used an unpinned Kubernetes delete")
			w.WriteHeader(http.StatusConflict)
			return
		}
		delete(f.kube, r.URL.Path)
		f.kubeDeletes = append(f.kubeDeletes, r.URL.Path)
		if f.loseDeleteResponse {
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}
	var object map[string]any
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&object) != nil {
		t.Error("unexpected Kubernetes owner action")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.kubeWrites++
	meta := object["metadata"].(map[string]any)
	meta["uid"], meta["resourceVersion"] = kindPKITestID(30+f.kubeWrites), "1"
	f.kube[r.URL.Path+"/"+meta["name"].(string)] = object
	if object["kind"] == "Issuer" && f.loseIssuerResponse {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(object)
}

func (f *routeIssuerFixture) openBao(t *testing.T, write bool, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.Header.Get("X-Vault-Namespace") != kubeobserve.ManagedHTTPSVaultNamespace || (!write && r.Header.Get("X-Vault-Token") != "hvb.read") ||
		r.Header.Get("Authorization") != "" || r.URL.Scheme+"://"+r.URL.Host != fixtureRouteOrigin || (r.Method != http.MethodGet) != write {
		t.Error("wrong OpenBao endpoint, role or credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if r.Method == http.MethodDelete {
		plan := f.route.IssuerPlan()
		account := routeIssuerObjects(plan, f.owner.vaultCA)[0]
		if f.kube[account.path()] != nil || f.bao[path] == nil || (!strings.HasPrefix(path, managedHTTPSPKIRolePrefix) &&
			!strings.HasPrefix(path, managedHTTPSAuthRolePrefix)) {
			t.Error("retirement attempted to remove an unowned OpenBao role or left the route ServiceAccount present")
			w.WriteHeader(http.StatusConflict)
			return
		}
		delete(f.bao, path)
		f.baoDeletes = append(f.baoDeletes, path)
		if f.loseDeleteResponse {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	if !write {
		if value, exists := f.bao[path]; exists {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": value})
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	f.baoWrites++
	var body map[string]string
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		t.Error("invalid OpenBao role payload")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	plan := f.route.IssuerPlan()
	stored := make(map[string]any)
	for field, value := range body {
		switch field {
		case "bound_service_account_names", "bound_service_account_namespaces", "token_policies", "key_usage", "allowed_domains":
			stored[field] = []string{value}
		case "ttl", "max_ttl":
			stored[field] = 86400
		case "token_ttl", "token_max_ttl":
			stored[field] = 60
		case "key_bits":
			stored[field] = 256
		default:
			switch value {
			case "true", "false":
				stored[field] = value == "true"
			default:
				stored[field] = value
			}
		}
	}
	switch path {
	case managedHTTPSPKIRolePrefix + plan.Namespace + "-" + plan.ServiceAccount:
		if body["allowed_domains"] != "{{identity.entity.aliases."+fixtureRouteAccessor+".metadata.service_account_name}}."+fixtureRouteSuffix ||
			body["allow_any_name"] != "false" || body["use_csr_sans"] != "false" || body["client_flag"] != "false" {
			t.Error("PKI owner did not constrain the certificate to the authenticated route hostname")
		}
	case managedHTTPSAuthRolePrefix + plan.Name:
		if body["token_policies"] != managedHTTPSRouteSigner || body["audience"] != "vault://"+plan.Namespace+"/"+plan.Name ||
			body["bound_service_account_namespaces"] != plan.Namespace || body["bound_service_account_names"] != plan.ServiceAccount {
			t.Error("OpenBao login role did not bind exact K8s ServiceAccount, audience and sign policy")
		}
		stored["token_explicit_max_ttl"], stored["token_num_uses"], stored["token_period"], stored["token_strictly_bind_ip"] = 0, 0, 0, false
	default:
		t.Errorf("unexpected OpenBao write path %s", path)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.bao[path] = stored
	w.WriteHeader(http.StatusNoContent)
}

func TestManagedHTTPSIssuerOwnerResolvesLostCreateAndRejectsReplacement(t *testing.T) {
	f := newRouteIssuerFixture(t)
	f.loseIssuerResponse = true
	check := func(context.Context) error { return nil }
	uid, err := f.owner.Ensure(t.Context(), f.route, check)
	if err != nil || uid != kindPKITestID(34) || f.kubeWrites != 4 || f.baoWrites != 2 {
		t.Fatalf("managed issuer enrollment uid=%q kube writes=%d Bao writes=%d error=%v", uid, f.kubeWrites, f.baoWrites, err)
	}
	if err := f.owner.journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenManagedHTTPSIssuerJournal("", f.volume, true)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	f.owner.journal = journal
	if replay, err := f.owner.Ensure(t.Context(), f.route, check); err != nil || replay != uid || f.kubeWrites != 4 || f.baoWrites != 2 {
		t.Fatalf("replay wrote another object or changed the issuer UID, got %q, %v", replay, err)
	}
	objects := routeIssuerObjects(f.route.IssuerPlan(), f.owner.vaultCA)
	issuer := f.kube[objects[len(objects)-1].path()]
	issuer["metadata"].(map[string]any)["uid"] = kindPKITestID(99)
	if replacement, err := f.owner.Ensure(t.Context(), f.route, check); err == nil || replacement != "" || f.kubeWrites != 4 {
		t.Fatalf("same-name replacement was adopted, got %q, %v", replacement, err)
	}
}

func TestManagedHTTPSIssuerOwnerBindsWorkloadServiceAccountLifetime(t *testing.T) {
	check := func(context.Context) error { return nil }
	enrolled := func(t *testing.T) (*routeIssuerFixture, *kubeobserve.ManagedHTTPSRoute, string) {
		t.Helper()
		f := newRouteIssuerFixture(t)
		initial, err := f.owner.Ensure(t.Context(), f.route, check)
		if err != nil || initial == "" {
			t.Fatalf("enroll managed issuer, uid=%q error=%v", initial, err)
		}
		target := f.route.IssuerTarget()
		target.ServiceAccountUID = kubeobserve.UID(kindPKITestID(99))
		replacement, err := kubeobserve.PlanManagedHTTPSRoute(f.route.IssuerProfile(), target)
		if err != nil {
			t.Fatal(err)
		}
		return f, replacement, initial
	}

	t.Run("existing issuer", func(t *testing.T) {
		f, replacement, initial := enrolled(t)
		kubeWrites, baoWrites := f.kubeWrites, f.baoWrites
		if uid, err := f.owner.Ensure(t.Context(), replacement, check); err == nil || uid != "" {
			t.Errorf("replacement workload ServiceAccount accepted the existing issuer, uid=%q error=%v", uid, err)
		}
		if uid, err := f.owner.Ensure(t.Context(), f.route, check); err != nil || uid != initial {
			t.Errorf("original workload ServiceAccount failed to replay its issuer, uid=%q error=%v", uid, err)
		}
		if err := f.owner.RetireAssigned(t.Context(), replacement, initial, check); err == nil {
			t.Error("replacement workload ServiceAccount retired the existing issuer")
		}
		if f.kubeWrites != kubeWrites || f.baoWrites != baoWrites || len(f.kubeDeletes) != 0 || len(f.baoDeletes) != 0 {
			t.Errorf("Kubernetes or OpenBao changed during rejection or replay, kube writes=%d deletes=%v Bao writes=%d deletes=%v",
				f.kubeWrites-kubeWrites, f.kubeDeletes, f.baoWrites-baoWrites, f.baoDeletes)
		}
	})

	t.Run("collected Kubernetes objects", func(t *testing.T) {
		f, replacement, initial := enrolled(t)
		plan := f.route.IssuerPlan()
		for _, object := range routeIssuerObjects(plan, f.owner.vaultCA) {
			delete(f.kube, object.path())
		}
		authRole := managedHTTPSAuthRolePrefix + plan.Name
		pkiRole := managedHTTPSPKIRolePrefix + plan.Namespace + "-" + plan.ServiceAccount
		if f.bao[authRole] == nil || f.bao[pkiRole] == nil {
			t.Fatal("expected both OpenBao roles to survive Kubernetes garbage collection")
		}
		kubeWrites, baoWrites := f.kubeWrites, f.baoWrites
		if uid, err := f.owner.Ensure(t.Context(), replacement, check); err == nil || uid != "" {
			t.Errorf("replacement workload ServiceAccount obtained an issuer before retirement, uid=%q error=%v", uid, err)
		}
		if f.kubeWrites != kubeWrites || f.baoWrites != baoWrites || len(f.kubeDeletes) != 0 || len(f.baoDeletes) != 0 {
			t.Fatalf("Kubernetes or OpenBao changed before confirmed retirement, kube writes=%d deletes=%v Bao writes=%d deletes=%v",
				f.kubeWrites-kubeWrites, f.kubeDeletes, f.baoWrites-baoWrites, f.baoDeletes)
		}
		if err := f.owner.RetireAssigned(t.Context(), f.route, initial, check); err != nil {
			t.Fatal(err)
		}
		if f.bao[authRole] != nil || f.bao[pkiRole] != nil || len(f.kubeDeletes) != 0 {
			t.Fatal("retirement did not revoke the original OpenBao roles after Kubernetes garbage collection")
		}
		if uid, err := f.owner.Ensure(t.Context(), replacement, check); err != nil || uid == "" || uid == initial {
			t.Fatalf("enroll replacement after confirmed retirement, uid=%q error=%v", uid, err)
		}
		if f.bao[authRole] == nil || f.bao[pkiRole] == nil {
			t.Fatal("replacement enrollment did not provision both OpenBao roles")
		}
	})
}

func TestManagedHTTPSIssuerOwnerRejectsUnownedAndDriftedResources(t *testing.T) {
	t.Run("foreign service account", func(t *testing.T) {
		f := newRouteIssuerFixture(t)
		plan := f.route.IssuerPlan()
		account := routeIssuerObjects(plan, f.owner.vaultCA)[0]
		object := account.document(kindPKITestID(50), plan.Deployment.NamespaceUID)
		meta := object["metadata"].(map[string]any)
		meta["uid"], meta["resourceVersion"] = kindPKITestID(51), "1"
		f.kube[account.path()] = object
		if uid, err := f.owner.Ensure(t.Context(), f.route, func(context.Context) error { return nil }); err == nil || uid != "" || f.kubeWrites != 0 || f.baoWrites != 0 {
			t.Fatalf("unowned route ServiceAccount was accepted, uid=%q error=%v", uid, err)
		}
	})
	t.Run("OpenBao policy drift", func(t *testing.T) {
		f := newRouteIssuerFixture(t)
		f.bao[managedHTTPSPolicyPrefix+ManagedHTTPSIssuerOwnerRole]["policy"] = `{"path":{"*":{"capabilities":["create","update"]}}}`
		if uid, err := f.owner.Ensure(t.Context(), f.route, func(context.Context) error { return nil }); err == nil || uid != "" || f.baoWrites != 0 || f.kubeWrites != 0 {
			t.Fatalf("broadened OpenBao writer policy accepted, uid=%q error=%v", uid, err)
		}
	})
	t.Run("stale workload", func(t *testing.T) {
		f := newRouteIssuerFixture(t)
		calls := 0
		uid, err := f.owner.Ensure(t.Context(), f.route, func(context.Context) error {
			calls++
			if calls == 1 {
				return nil
			}
			return workloadfence.ErrStale
		})
		if !errors.Is(err, workloadfence.ErrStale) || uid != "" || f.kubeWrites != 0 || f.baoWrites != 0 {
			t.Fatalf("stale workload performed side effects, uid=%q error=%v", uid, err)
		}
	})
}

func TestManagedHTTPSIssuerRetireRecoversAfterLostDeletes(t *testing.T) {
	f := newRouteIssuerFixture(t)
	check := func(context.Context) error { return nil }
	initial, err := f.owner.Ensure(t.Context(), f.route, check)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.owner.RetireAssigned(t.Context(), f.route, kindPKITestID(99), check); err == nil ||
		len(f.kubeDeletes) != 0 || len(f.baoDeletes) != 0 {
		t.Fatalf("a different Issuer UID authorized destructive effects, got %v", err)
	}
	f.loseDeleteResponse = true
	if err := f.owner.RetireAssigned(t.Context(), f.route, initial, check); err != nil {
		t.Fatal(err)
	}
	objects := routeIssuerObjects(f.route.IssuerPlan(), f.owner.vaultCA)
	wantKube := []string{objects[3].path(), objects[2].path(), objects[1].path(), objects[0].path()}
	plan := f.route.IssuerPlan()
	wantBao := []string{managedHTTPSAuthRolePrefix + plan.Name, managedHTTPSPKIRolePrefix + plan.Namespace + "-" + plan.ServiceAccount}
	if !slices.Equal(f.kubeDeletes, wantKube) || !slices.Equal(f.baoDeletes, wantBao) {
		t.Fatalf("retirement order differs from the enrolled grant dependencies, got %v, %v", f.kubeDeletes, f.baoDeletes)
	}
	if err := f.owner.RetireAssigned(t.Context(), f.route, initial, check); err != nil || !slices.Equal(f.kubeDeletes, wantKube) || !slices.Equal(f.baoDeletes, wantBao) {
		t.Fatalf("retirement replay modified provider records, got %v", err)
	}
	if err := f.owner.RetireAssigned(t.Context(), f.route, kindPKITestID(99), check); err == nil ||
		!slices.Equal(f.kubeDeletes, wantKube) || !slices.Equal(f.baoDeletes, wantBao) {
		t.Fatalf("retirement replay accepted a different old Issuer UID, got %v", err)
	}
	if uid, err := f.owner.Ensure(t.Context(), f.route, check); err != nil || uid == "" || uid == initial {
		t.Fatalf("reauthorized route did not get an independent issuer lifetime, uid=%q err=%v", uid, err)
	}
}

func TestManagedHTTPSIssuerRetireRejectsPartialOwnership(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*routeIssuerFixture)
	}{
		{"same-name ServiceAccount replacement", func(f *routeIssuerFixture) {
			account := routeIssuerObjects(f.route.IssuerPlan(), f.owner.vaultCA)[0]
			f.kube[account.path()]["metadata"].(map[string]any)["uid"] = kindPKITestID(99)
		}},
		{"namespace replacement", func(f *routeIssuerFixture) {
			f.kube["/api/v1/namespaces/"+f.route.IssuerPlan().Namespace]["metadata"].(map[string]any)["uid"] = kindPKITestID(99)
		}},
		{"foreign OpenBao policy", func(f *routeIssuerFixture) {
			f.bao[managedHTTPSAuthRolePrefix+f.route.IssuerPlan().Name]["token_policies"] = []string{"foreign-policy"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRouteIssuerFixture(t)
			check := func(context.Context) error { return nil }
			initial, err := f.owner.Ensure(t.Context(), f.route, check)
			if err != nil {
				t.Fatal(err)
			}
			tc.alter(f)
			if err := f.owner.RetireAssigned(t.Context(), f.route, initial, check); err == nil || len(f.kubeDeletes) != 0 || len(f.baoDeletes) != 0 {
				t.Fatalf("retirement touched provider records with partial proof, got %v", err)
			}
		})
	}
}

func TestManagedHTTPSIssuerBootstrapNamespacedSigningAndAgentRoles(t *testing.T) {
	root, child, childKey := routeIssuerTestCAs(t, "."+fixtureRouteSuffix)
	rootPEM, childPEM := kindPKIPublicPEM(root), kindPKIPublicPEM(child)
	anchors := map[string]string{"root.crt": rootPEM}
	const base = kubeobserve.ManagedHTTPSVaultNamespace + "/"
	const pki = base + kubeobserve.ManagedHTTPSVaultPKIMount
	const auth = base + "auth/k8s-managed-https/"
	rootID, keyID, issuerID, parentID := kindPKITestID(1), kindPKITestID(2), kindPKITestID(3), kindPKITestID(4)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: child.Subject}, childKey)
	if err != nil {
		t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	chain := []string{childPEM, rootPEM}
	post := func(path string, fields, reply map[string]any) kindPKITestStep {
		return kindPKITestStep{method: http.MethodPost, path: path, fields: fields, reply: reply}
	}
	get := func(path string, data map[string]any) kindPKITestStep {
		return kindPKITestStep{method: http.MethodGet, path: path, reply: data}
	}
	steps := []kindPKITestStep{
		get("pki-root/issuer/default", map[string]any{"issuer_id": rootID, "certificate": rootPEM}),
		post("sys/namespaces/"+kubeobserve.ManagedHTTPSVaultNamespace, map[string]any{}, nil),
		post(base+"sys/mounts/"+kubeobserve.ManagedHTTPSVaultPKIMount, map[string]any{
			"type": "pki", "config": map[string]string{"max_lease_ttl": kindPKICATTL.String()},
		}, nil),
		post(pki+"/intermediate/generate/internal", map[string]any{
			"common_name": child.Subject.CommonName, "key_type": "ec", "key_bits": 256, "format": "pem", "exclude_cn_from_sans": true,
		}, map[string]any{"csr": csr, "key_id": keyID}),
		post("pki-root/issuer/"+rootID+"/sign-intermediate", map[string]any{
			"csr": csr, "common_name": child.Subject.CommonName, "use_csr_values": false, "exclude_cn_from_sans": true,
			"format": "pem", "ttl": kindPKICATTL.String(), "max_path_length": 0, "permitted_dns_domains": []string{"." + fixtureRouteSuffix},
		}, map[string]any{"certificate": childPEM, "issuing_ca": rootPEM, "ca_chain": chain}),
		post(pki+"/intermediate/set-signed", map[string]any{"certificate": childPEM + rootPEM}, map[string]any{
			"imported_issuers": []string{parentID, issuerID}, "imported_keys": []string{}, "existing_issuers": []string{},
			"mapping": map[string]string{parentID: "", issuerID: keyID},
		}),
		post(pki+"/config/issuers", map[string]any{"default": issuerID, "default_follows_latest_issuer": false}, nil),
		get(pki+"/issuer/default", map[string]any{"issuer_id": issuerID, "key_id": keyID, "certificate": childPEM, "ca_chain": chain}),
		post(base+"sys/auth/k8s-managed-https", map[string]any{"type": "kubernetes"}, nil),
		post(auth+"config", map[string]any{
			"kubernetes_host": FoundationKubernetesHost, "kubernetes_ca_cert": rootPEM, "disable_local_ca_jwt": false,
		}, nil),
		get(base+"sys/auth", map[string]any{"k8s-managed-https/": map[string]any{"type": "kubernetes", "accessor": fixtureRouteAccessor, "local": false}}),
	}
	policies, err := routeIssuerPolicies(fixtureRouteAccessor, fixtureRouteSuffix, issuerID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{managedHTTPSRouteSigner, ManagedHTTPSIssuerReaderRole, ManagedHTTPSIssuerOwnerRole} {
		steps = append(steps, post(base+managedHTTPSPolicyPrefix+name, map[string]any{"policy": policies[name]}, nil))
	}
	for _, role := range []string{ManagedHTTPSIssuerReaderRole, ManagedHTTPSIssuerOwnerRole} {
		steps = append(steps, post(auth+"role/"+role, map[string]any{
			"bound_service_account_names": []string{ManagedHTTPSIssuerOwnerRole}, "bound_service_account_namespaces": []string{"prt-openbao"},
			"audience": "iori://kind/" + role, "alias_name_source": "serviceaccount_uid", "token_policies": []string{role},
			"token_no_default_policy": true, "token_ttl": 300, "token_max_ttl": 300, "token_type": "batch",
		}, nil))
	}
	bao, calls := serveKindPKIFixture(t, steps)
	if err := bao.prepareKindManagedHTTPS(t.Context(), kindPKITestToken, rootPEM, anchors, fixtureRouteSuffix); err != nil || int(calls.Load()) != len(steps) {
		t.Fatalf("managed HTTPS bootstrap got %d of %d expected requests, error %v", calls.Load(), len(steps), err)
	}
	if len(anchors) != 1 {
		t.Fatal("route bootstrap changed the existing public trust inventory")
	}
}

func TestManagedHTTPSIssuerPolicyLimitsSignerAndDelegatedRoleWrites(t *testing.T) {
	policies, err := routeIssuerPolicies(fixtureRouteAccessor, fixtureRouteSuffix, kindPKITestID(8))
	if err != nil {
		t.Fatal(err)
	}
	decode := func(name string) map[string]routeIssuerACL {
		var rules struct{ Path map[string]routeIssuerACL }
		if err := json.Unmarshal([]byte(policies[name]), &rules); err != nil {
			t.Fatal(err)
		}
		return rules.Path
	}
	sign := decode(managedHTTPSRouteSigner)
	wantPath := "pki-managed-https/sign/{{identity.entity.aliases.auth_kubernetes_ab1234cd.metadata.service_account_namespace}}-" +
		"{{identity.entity.aliases.auth_kubernetes_ab1234cd.metadata.service_account_name}}"
	rule := sign[wantPath]
	if len(sign) != 1 || !slices.Equal(rule.Capabilities, []string{"update"}) || !slices.Equal(rule.Required, []string{"alt_names", "csr", "exclude_cn_from_sans", "ttl"}) ||
		!slices.Equal(rule.Allowed["alt_names"], []string{"*." + fixtureRouteSuffix}) || !slices.Equal(rule.Denied["alt_names"], []string{"*,*", "*@*"}) {
		t.Fatalf("unexpected route-scoped signing policy %+v", sign)
	}
	writer := decode(ManagedHTTPSIssuerOwnerRole)
	if len(writer) != 2 {
		t.Fatalf("unexpected OpenBao writer paths %+v", writer)
	}
	auth := writer["auth/k8s-managed-https/role/bao-iori-web-*"]
	if !slices.Equal(auth.Allowed["token_policies"], []string{managedHTTPSRouteSigner}) ||
		!slices.Contains(auth.Required, "token_policies") || !slices.Equal(auth.Allowed["token_no_default_policy"], []string{"true"}) {
		t.Fatal("the delegated auth role writer can select other OpenBao policies")
	}
	pki := writer["pki-managed-https/roles/+"]
	for field, value := range map[string]string{
		"issuer_ref": kindPKITestID(8), "allow_localhost": "false", "allow_subdomains": "false", "allow_glob_domains": "false",
		"allow_any_name": "false", "allow_wildcard_certificates": "false", "allowed_domains_template": "true", "use_csr_sans": "false",
		"use_csr_common_name": "false", "allow_ip_sans": "false", "client_flag": "false", "server_flag": "true", "max_ttl": "24h0m0s",
	} {
		if !slices.Equal(pki.Allowed[field], []string{value}) || !slices.Contains(pki.Required, field) {
			t.Errorf("route PKI writer can change %s", field)
		}
	}
}

func routeIssuerTestCAs(t *testing.T, dnsConstraint string) (*x509.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, childKey := kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	childTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Iori Kind " + kindRouteIssuerAuthority + " CA"},
		NotBefore: now.Add(-30 * time.Second), NotAfter: now.Add(kindPKICATTL), BasicConstraintsValid: true,
		IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{dnsConstraint},
	}
	der, err := x509.CreateCertificate(rand.Reader, childTemplate, root, &childKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	child, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root, child, childKey
}

func TestManagedHTTPSIssuerWritesOnlyForConfirmedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		stale      bool
		wantChecks int
		wantWrites int
	}{
		{"denied read", http.StatusForbidden, false, 0, 0},
		{"unavailable read", http.StatusServiceUnavailable, false, 0, 0},
		{"different role", http.StatusOK, false, 0, 0},
		{"withdrawn before write", http.StatusNotFound, true, 1, 0},
		{"lost create response", http.StatusNotFound, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRouteIssuerFixture(t)
			roles, err := routeIssuerOpenBaoRoles(f.route.IssuerPlan(), routeIssuerAuthority{Accessor: fixtureRouteAccessor, IssuerID: kindPKITestID(7)})
			if err != nil {
				t.Fatal(err)
			}
			role := roles[0]
			checks, logins := 0, 0
			f.owner.writer.login = func(context.Context) (string, time.Time, error) {
				logins++
				return "hvb.write", time.Now().Add(time.Minute), nil
			}
			f.owner.reader.bao.http.Transport = issuerTestTransport(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/"+role.path {
					t.Fatal("unexpected OpenBao endpoint")
				}
				if r.Method == http.MethodGet && f.baoWrites == 0 {
					if tc.status == http.StatusOK {
						w.Header().Set("Content-Type", "application/json")
						_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]bool{"allow_any_name": true}})
					} else {
						w.WriteHeader(tc.status)
					}
					return
				}
				if r.Method == http.MethodPost {
					f.openBao(t, true, httptest.NewRecorder(), r)
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				f.openBao(t, false, w, r)
			})
			check := func(context.Context) error {
				checks++
				if tc.stale {
					return workloadfence.ErrStale
				}
				return nil
			}
			err = f.owner.ensureRouteIssuerRole(t.Context(), role, check)
			if (err == nil) != (tc.wantWrites == 1) || (tc.stale && !errors.Is(err, workloadfence.ErrStale)) {
				t.Fatalf("unexpected result %v", err)
			}
			if err == nil {
				if err := f.owner.ensureRouteIssuerRole(t.Context(), role, check); err != nil {
					t.Fatal(err)
				}
			}
			if checks != tc.wantChecks || logins != tc.wantWrites || f.baoWrites != tc.wantWrites {
				t.Fatalf("checks=%d writer logins=%d writes=%d", checks, logins, f.baoWrites)
			}
		})
	}
}
