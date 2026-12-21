// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func TestBaoDatabaseCertificateController(t *testing.T) {
	f := newDatabaseDataCertificateFixture(t)
	fixture := newDatabaseCertificateControllerTestAPI(t, f)
	var confirmations atomic.Int32
	var changeAfter atomic.Int32
	fixture.cfg.Confirm = func(_ context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
		if key != f.publication.Key {
			t.Error("wrong publication queried")
		}
		count := confirmations.Add(1)
		generation := uint64(3)
		if limit := changeAfter.Load(); limit > 0 && count > limit {
			generation++
		}
		now := time.Now()
		return BaoDatabaseDataPKIConfirmation{Publication: f.publication, ServerSPKISHA256: fixture.cfg.ServerSPKISHA256,
			Assignment: DatabaseEnrollmentConfirmation{Scope: f.publication.Key.Scope, EnrollmentGeneration: f.publication.Enrollment.Generation,
				AssignmentID: "fixture", AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: generation,
				ObservedAt: now, ValidUntil: now.Add(5 * time.Second)}}, nil
	}
	run := func(create bool) (DatabaseDataEnrollmentDesired, error) {
		return reconcileDatabaseCertificateObjects(t.Context(), fixture.cfg, fixture.kube, f.publication, fixture.plan, create)
	}
	if _, err := run(false); err != ErrBaoDatabaseCertificatePending || fixture.totalWrites() != 0 {
		t.Fatalf("readback should report an absent Certificate without creating it: %v", err)
	}
	changeAfter.Store(confirmations.Load() + 1)
	if _, err := run(true); err == nil || fixture.totalWrites() != 0 {
		t.Fatal("changed WAL generation permitted a Kubernetes write")
	}
	changeAfter.Store(0)
	before := confirmations.Load()
	if _, err := run(true); err != ErrBaoDatabaseCertificatePending || fixture.totalWrites() != 5 || confirmations.Load()-before != 6 {
		t.Fatalf("pending issuance did not create five exact objects with a fresh WAL check for every write: %v", err)
	}
	fixture.checkIssuerTokenGrant(t)
	fixture.completeIssuance(t, f, 1)
	if _, err := run(false); !errors.Is(err, ErrBaoDatabaseCertificatePending) || fixture.totalWrites() != 5 {
		t.Fatalf("readback with a verified issuance and missing Secret grant must remain pending: %v", err)
	}
	fixture.mu.Lock()
	readerMeta := fixture.objects[fixture.readerPath]["metadata"].(map[string]any)
	readerMeta["uid"] = kindPKITestID(94)
	fixture.mu.Unlock()
	if _, err := run(true); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 5 {
		t.Fatalf("a replacement data reader account permitted a grant write: %v", err)
	}
	fixture.mu.Lock()
	readerMeta["uid"] = fixture.cfg.DataReaderUID
	fixture.objects[fixture.grantBindingPath] = map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": f.certificate.Spec.SecretName, "namespace": "prt-iori", "uid": kindPKITestID(94), "resourceVersion": "1"},
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": f.certificate.Spec.SecretName},
		"subjects": []any{map[string]any{"kind": "Group", "name": "system:authenticated"}},
	}
	fixture.mu.Unlock()
	if _, err := run(true); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 5 {
		t.Fatalf("creating a Role would activate a drifted binding: %v", err)
	}
	fixture.mu.Lock()
	delete(fixture.objects, fixture.grantBindingPath)
	fixture.mu.Unlock()
	changeAfter.Store(confirmations.Load() + 2)
	if _, err := run(true); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 6 {
		t.Fatalf("changed WAL after Role creation should block the binding: %v", err)
	}
	changeAfter.Store(0)
	fixture.mu.Lock()
	grantRule := fixture.objects[fixture.grantRolePath]["rules"].([]any)[0].(map[string]any)
	grantRule["resourceNames"] = []any{f.certificate.Spec.SecretName, "unrelated-secret"}
	fixture.mu.Unlock()
	if _, err := run(true); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 6 {
		t.Fatalf("a broader Role was allowed to reach the data reader binding: %v", err)
	}
	fixture.mu.Lock()
	grantRule["resourceNames"] = []any{f.certificate.Spec.SecretName}
	fixture.mu.Unlock()
	if _, err := run(true); err != nil || fixture.totalWrites() != 7 {
		t.Fatalf("reconciliation did not complete the previously fenced Secret binding: %v", err)
	}
	fixture.checkSecretGrant(t, f.certificate)
	desired, err := run(false)
	if err != nil || desired.Publication != f.publication || desired.CertificatePEM != kindPKIPublicPEM(f.leaf) ||
		desired.CertificateSPKISHA256 != sha256.Sum256(f.leaf.RawSubjectPublicKeyInfo) || fixture.totalWrites() != 7 {
		t.Fatalf("current public issuance did not verify through readback: %v", err)
	}
	if recovered, err := run(true); err != nil || recovered != desired || fixture.totalWrites() != 7 {
		t.Fatalf("idempotent reconciliation did not preserve the issued certificate: %v", err)
	}
	fixture.mu.Lock()
	subject := fixture.objects[fixture.grantBindingPath]["subjects"].([]any)[0].(map[string]any)
	subject["name"] = "iori-proxy"
	fixture.mu.Unlock()
	for _, create := range []bool{false, true} {
		if _, err := run(create); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 7 {
			t.Fatalf("binding for the former proxy reader was accepted with create=%t: %v", create, err)
		}
	}
	fixture.mu.Lock()
	subject["name"] = "iori-api"
	fixture.mu.Unlock()
	renewed := f
	leaf, chain := f.issue(t, func(template *x509.Certificate) { template.SerialNumber = big.NewInt(5) })
	renewed.leaf = leaf
	renewed.secret.Data = map[string][]byte{"tls.crt": chain, "ca.crt": f.secret.Data["ca.crt"]}
	revisionTwoPath := fixture.completeIssuance(t, renewed, 2)
	if got, err := run(false); err != nil || got.CertificatePEM != kindPKIPublicPEM(leaf) ||
		got.CertificatePEM == desired.CertificatePEM || fixture.totalWrites() != 7 {
		t.Fatalf("readback of revision two did not yield the renewed leaf: %v", err)
	}
	for _, tc := range []struct {
		name, path, field, value string
		want                     error
	}{
		{"replaced request UID", revisionTwoPath, "uid", kindPKITestID(99), errDatabaseDataCertificate},
		{"changed request resourceVersion", revisionTwoPath, "resourceVersion", "999", ErrBaoDatabaseCertificatePending},
		{"changed certificate resourceVersion", fixture.certPath, "resourceVersion", "999", ErrBaoDatabaseCertificatePending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture.mu.Lock()
			metadata := fixture.objects[tc.path]["metadata"].(map[string]any)
			old := metadata[tc.field]
			fixture.afterRead = func(path string) {
				if path == revisionTwoPath {
					metadata[tc.field] = tc.value
					fixture.afterRead = nil
				}
			}
			fixture.mu.Unlock()
			_, err := run(false)
			fixture.mu.Lock()
			metadata[tc.field] = old
			fixture.afterRead = nil
			fixture.mu.Unlock()
			if !errors.Is(err, tc.want) || fixture.totalWrites() != 7 {
				t.Fatalf("unstable issuance was accepted: %v", err)
			}
		})
	}
	fixture.mu.Lock()
	grantRole := fixture.objects[fixture.grantRolePath]
	delete(fixture.objects, fixture.grantRolePath)
	fixture.mu.Unlock()
	if _, err := run(true); !errors.Is(err, errDatabaseDataCertificate) || fixture.totalWrites() != 7 {
		t.Fatalf("a binding from an earlier Role lifetime permitted the new Role creation: %v", err)
	}

	fixture.mu.Lock()
	fixture.objects[fixture.grantRolePath] = grantRole
	role := fixture.objects[fixture.rolePath]
	rule := role["rules"].([]any)[0].(map[string]any)
	rule["resourceNames"] = []any{"another-issuer"}
	fixture.mu.Unlock()
	if _, err := run(true); err == nil || err == ErrBaoDatabaseCertificatePending || fixture.totalWrites() != 7 {
		t.Fatal("drifted TokenRequest Role was adopted or rewritten")
	}
	fixture.mu.Lock()
	rule["resourceNames"] = []any{fixture.plan.Issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name}
	rootMeta := fixture.objects[fixture.certPath]["metadata"].(map[string]any)
	rootMeta["uid"] = kindPKITestID(94)
	fixture.mu.Unlock()
	if _, err := run(true); err == nil || err == ErrBaoDatabaseCertificatePending || fixture.totalWrites() != 7 {
		t.Fatal("replacement Certificate was allowed to take ownership of another lifetime")
	}
}

func TestBaoDatabaseCertificateControllerProjectedAPI(t *testing.T) {
	f := newDatabaseDataCertificateFixture(t)
	fixture := newDatabaseCertificateControllerTestAPI(t, f)
	cfg := fixture.cfg
	writeDatabaseTokenFixture(t, cfg.KubernetesTokenFile, databaseCertificateControllerTestJWT(t, cfg, func(claims map[string]any) {
		claims["aud"] = []string{"vault://another.example"}
	}))
	if kube, _, err := openDatabaseCertificateControllerAPI(cfg); err == nil || kube.client != nil {
		t.Fatal("another projected audience was accepted for Kubernetes mutation")
	}
	for _, account := range []string{"iori-proxy", "iori-api"} {
		writeDatabaseTokenFixture(t, cfg.KubernetesTokenFile, databaseCertificateControllerTestJWT(t, cfg, func(claims map[string]any) {
			claims["sub"] = "system:serviceaccount:prt-iori:" + account
			identity := claims["kubernetes.io"].(map[string]any)
			identity["namespace"] = "prt-iori"
			identity["serviceaccount"] = map[string]string{"name": account, "uid": kindPKITestID(90)}
		}))
		if kube, _, err := openDatabaseCertificateControllerAPI(cfg); err == nil || kube.client != nil {
			t.Fatalf("%s identity was accepted for Kubernetes issuance", account)
		}
	}
}

type databaseCertificateControllerTestAPI struct {
	mu         sync.Mutex
	objects    map[string]map[string]any
	writes     int
	cfg        BaoDatabaseCertificateControllerConfig
	kube       kubernetesAPI
	plan       BaoDatabaseDataPKIPlan
	token      string
	paths      map[string]string
	writePaths map[string]bool
	afterRead  func(path string)

	certPath, issuerPath, rolePath              string
	grantRolePath, grantBindingPath, readerPath string
}

func newDatabaseCertificateControllerTestAPI(t *testing.T, f databaseDataCertificateFixture) *databaseCertificateControllerTestAPI {
	t.Helper()
	dir := t.TempDir()
	apiCAKey := kindPKITestKey(t)
	now := time.Now().UTC()
	apiCA := kindPKITestCA(t, "Database test Kubernetes CA", 30, 0, now, 24*time.Hour, apiCAKey, nil, apiCAKey)
	caFile, tokenFile := filepath.Join(dir, "api-ca.crt"), filepath.Join(dir, "token")
	writeDatabaseTokenFixture(t, caFile, kindPKIPublicPEM(apiCA))
	cfg := BaoDatabaseCertificateControllerConfig{KubernetesCAFile: caFile, KubernetesTokenFile: tokenFile,
		PodName: "openbao-platform-controller-0", PodUID: kindPKITestID(91), CertManagerUID: kindPKITestID(92),
		DataReaderUID: kindPKITestID(93),
		D5IssuerID:    kindPKITestID(95), KubernetesAccessor: "auth_kubernetes_123abc", OpenBaoTLSCA: []byte(f.anchors["root.crt"]),
		Anchors: f.anchors, ServerSPKISHA256: sha256.Sum256([]byte("confirmed OpenBao server key"))}
	plan, err := PlanBaoDatabaseDataPKI(f.publication, cfg.D5IssuerID, cfg.OpenBaoTLSCA, cfg.KubernetesAccessor)
	if err != nil {
		t.Fatal(err)
	}
	token := databaseCertificateControllerTestJWT(t, cfg, nil)
	writeDatabaseTokenFixture(t, tokenFile, token)
	kube, _, err := openDatabaseCertificateControllerAPI(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const requesterPath = "/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"
	const readerPath = "/api/v1/namespaces/prt-iori/serviceaccounts/iori-api"
	root := databaseCertificateControllerRoot(f.publication, f.certificate)
	fixture := &databaseCertificateControllerTestAPI{cfg: cfg, kube: kube, plan: plan, token: token,
		certPath:   root.collection + "/" + root.name,
		readerPath: readerPath, objects: make(map[string]map[string]any),
		paths: map[string]string{requesterPath: "ServiceAccount", readerPath: "ServiceAccount"}, writePaths: make(map[string]bool)}
	fixture.objects[requesterPath] = map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
		"name": "cert-manager", "namespace": "prt-cert-manager", "uid": cfg.CertManagerUID, "resourceVersion": "42",
	}}
	fixture.objects[readerPath] = map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{
		"name": "iori-api", "namespace": "prt-iori", "uid": cfg.DataReaderUID, "resourceVersion": "43",
	}}
	children := databaseCertificateControllerChildren(f.certificate, plan, kindPKITestID(1))
	for _, item := range append([]databaseCertificateControllerObject{root}, children[:]...) {
		path := item.collection + "/" + item.name
		fixture.paths[path], fixture.writePaths[path] = item.kind, true
		if item.kind == "Issuer" {
			fixture.issuerPath = path
		}
		if item.kind == "Role" {
			fixture.rolePath = path
		}
	}
	grantRole, grantBinding := databaseCertificateReadGrant(f.certificate, kindPKITestID(1), cfg.DataReaderUID)
	fixture.grantRolePath, fixture.grantBindingPath = grantRole.collection+"/"+grantRole.name, grantBinding.collection+"/"+grantBinding.name
	fixture.paths[fixture.grantRolePath], fixture.paths[fixture.grantBindingPath] = "Role", "RoleBinding"
	fixture.writePaths[fixture.grantRolePath], fixture.writePaths[fixture.grantBindingPath] = true, true
	// Only dialling is redirected. The concrete client's fixed Kubernetes
	// origin, TLS name check and installed root validation remain in use.
	serverKey := kindPKITestKey(t)
	serverCert := &x509.Certificate{SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "kubernetes.default.svc"},
		DNSNames: []string{"kubernetes.default.svc"}, NotBefore: apiCA.NotBefore, NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, serverCert, apiCA, &serverKey.PublicKey, apiCAKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(fixture.serve))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: serverKey}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(kube.client.CloseIdleConnections)
	kube.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return fixture
}

func (f *databaseCertificateControllerTestAPI) totalWrites() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

func (f *databaseCertificateControllerTestAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Host != "kubernetes.default.svc:443" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		if f.paths[path] == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	case http.MethodPost:
		var document map[string]any
		if json.NewDecoder(r.Body).Decode(&document) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		metadata, _ := document["metadata"].(map[string]any)
		name, _ := metadata["name"].(string)
		path += "/" + name
		if !f.writePaths[path] || metadata["namespace"] != databaseDataCertificateNamespace || document["kind"] != f.paths[path] {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.objects[path] != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.writes++
		metadata["uid"], metadata["resourceVersion"] = kindPKITestID(f.writes), "1"
		if document["kind"] == "Certificate" || document["kind"] == "Issuer" {
			metadata["generation"] = 1
		}
		f.objects[path] = document
		if document["kind"] == "RoleBinding" {
			// Simulate a competing successful CREATE before our readback.
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if f.objects[path] == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(f.objects[path])
	if r.Method == http.MethodGet && f.afterRead != nil {
		f.afterRead(path)
	}
}

func (f *databaseCertificateControllerTestAPI) checkIssuerTokenGrant(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	name := f.plan.Issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name
	account := f.objects[databaseCertificateControllerCoreCollection+"/serviceaccounts/"+name]
	binding := f.objects[databaseCertificateControllerRBACCollection+"/rolebindings/"+name]
	role := f.objects[f.rolePath]
	rules, rulesOK := role["rules"].([]any)
	subjects, subjectsOK := binding["subjects"].([]any)
	if account["automountServiceAccountToken"] != false || !rulesOK || len(rules) != 1 || !subjectsOK || len(subjects) != 1 {
		t.Fatal("unexpected issuer account, Role or RoleBinding")
	}
	rule, ruleOK := rules[0].(map[string]any)
	subject, subjectOK := subjects[0].(map[string]any)
	ref, refOK := binding["roleRef"].(map[string]any)
	if !ruleOK || !subjectOK || !refOK || len(rule) != 4 || !baoAuditSingleton(rule["apiGroups"], "") ||
		!baoAuditSingleton(rule["resources"], "serviceaccounts/token") || !baoAuditSingleton(rule["resourceNames"], name) ||
		!baoAuditSingleton(rule["verbs"], "create") || subject["kind"] != "ServiceAccount" ||
		subject["namespace"] != "prt-cert-manager" || subject["name"] != "cert-manager" ||
		ref["kind"] != "Role" || ref["apiGroup"] != databaseCertificateControllerRBACGroup || ref["name"] != name {
		t.Fatal("issuer TokenRequest grant did not bind the exact account and cert-manager principal")
	}
}

func (f *databaseCertificateControllerTestAPI) checkSecretGrant(t *testing.T, certificate BaoDatabaseDataCertificate) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	role, binding := f.objects[f.grantRolePath], f.objects[f.grantBindingPath]
	name := certificate.Spec.SecretName
	wantRules := []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "resourceNames": []any{name}, "verbs": []any{"get"}}}
	wantRef := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}
	wantSubjects := []any{map[string]any{"kind": "ServiceAccount", "namespace": "prt-iori", "name": "iori-api"}}
	if !reflect.DeepEqual(role["rules"], wantRules) || !reflect.DeepEqual(binding["roleRef"], wantRef) || !reflect.DeepEqual(binding["subjects"], wantSubjects) {
		t.Fatal("expected a named TLS Secret GET grant to the iori-api ServiceAccount")
	}
	wantOwners := []any{map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": certificate.Metadata.Name,
		"uid": f.objects[f.certPath]["metadata"].(map[string]any)["uid"]}}
	for _, object := range []map[string]any{role, binding} {
		meta, _ := object["metadata"].(map[string]any)
		annotations, _ := meta["annotations"].(map[string]any)
		if meta["name"] != name || meta["namespace"] != "prt-iori" || !reflect.DeepEqual(meta["ownerReferences"], wantOwners) ||
			annotations["iori.pro-robotech.io/database-data-reader-uid"] != f.cfg.DataReaderUID {
			t.Fatal("Secret RBAC object lost the certificate owner or data reader UID pin")
		}
	}
}

func (f *databaseCertificateControllerTestAPI) completeIssuance(t *testing.T, material databaseDataCertificateFixture, revision int64) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	owner := baoDatabaseDataCertificateOwnerReference{APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
		Name: material.certificate.Metadata.Name, UID: f.objects[f.certPath]["metadata"].(map[string]any)["uid"].(string)}
	f.objects[f.issuerPath]["status"] = map[string]any{"conditions": []BaoDatabaseDataCertificateCondition{
		{Type: "Ready", Status: "True", ObservedGeneration: 1},
	}}
	f.objects[f.certPath]["status"] = BaoDatabaseDataCertificateStatus{Revision: revision, NotBefore: material.leaf.NotBefore,
		NotAfter: material.leaf.NotAfter, Conditions: []BaoDatabaseDataCertificateCondition{{Type: "Ready", Status: "True", ObservedGeneration: 1}}}
	f.objects[f.certPath]["metadata"].(map[string]any)["resourceVersion"] = strconv.FormatInt(200+revision, 10)
	revisionLabel := strconv.FormatInt(revision, 10)
	var request baoDatabaseDataCertificateRequest
	request.APIVersion, request.Kind = databaseDataCertificateVersion, "CertificateRequest"
	request.Metadata = BaoDatabaseDataCertificateMetadata{Name: owner.Name + "-" + revisionLabel, Namespace: databaseDataCertificateNamespace,
		UID: kindPKITestID(96 + int(revision)), ResourceVersion: strconv.FormatInt(100+revision, 10), OwnerReferences: []baoDatabaseDataCertificateOwnerReference{owner},
		Annotations: map[string]string{"cert-manager.io/certificate-name": owner.Name, "cert-manager.io/certificate-revision": revisionLabel}}
	request.Spec.IssuerRef, request.Spec.Duration = material.certificate.Spec.IssuerRef, material.certificate.Spec.Duration
	request.Spec.Username, request.Spec.UID = "system:serviceaccount:prt-cert-manager:cert-manager", f.cfg.CertManagerUID
	request.Spec.Usages, request.Spec.Request = material.certificate.Spec.Usages, material.csr(t, material.leafKey)
	request.Status.Certificate, request.Status.CA = material.secret.Data["tls.crt"], material.secret.Data["ca.crt"]
	request.Status.Conditions = []BaoDatabaseDataCertificateCondition{{Type: "Approved", Status: "True"}, {Type: "Ready", Status: "True", Reason: "Issued"}}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	path := databaseCertificateControllerCMCollection + "/certificaterequests/" + request.Metadata.Name
	f.paths[path] = "CertificateRequest"
	f.objects[path], err = nativecreate.DecodeObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func databaseCertificateControllerTestJWT(t *testing.T, cfg BaoDatabaseCertificateControllerConfig, change func(map[string]any)) string {
	t.Helper()
	return databaseTokenTestJWT(t, time.Now(), kubernetesIssuer, func(claims map[string]any) {
		identity, _ := claims["kubernetes.io"].(map[string]any)
		identity["pod"] = map[string]string{"name": cfg.PodName, "uid": cfg.PodUID}
		if change != nil {
			change(claims)
		}
	})
}
