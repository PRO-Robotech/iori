// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDatabaseDataEnrollmentRequiresExactConfirmation(t *testing.T) {
	const origin = "https://openbao.example"
	cfg, desired := databaseDataEnrollmentFixture(origin)
	fixture := newDatabaseDataCertificateFixture(t)
	desired.Publication = fixture.publication
	desired.CertificatePEM = kindPKIPublicPEM(fixture.leaf)
	desired.CertificateSPKISHA256 = sha256.Sum256(fixture.leaf.RawSubjectPublicKeyInfo)
	for _, scenario := range []struct {
		name   string
		mutate func(*DatabaseDataEnrollmentConfirmation)
	}{
		{"exact", nil},
		{"other order", func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.Key.RequestID = "other" }},
		{"other attempt", func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.AttemptID = uuid.NewString() }},
		{"other Environment", func(f *DatabaseDataEnrollmentConfirmation) {
			f.Publication.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}},
		{"other namespace ID", func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.Enrollment.NamespaceID = "another" }},
		{"other mount", func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.Enrollment.MountAccessor = "kv_another" }},
		{"other version", func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.Binding.Reference.Version = "2" }},
		{"other server", func(f *DatabaseDataEnrollmentConfirmation) { f.ServerSPKISHA256[0] ^= 1 }},
		{"renewal with same key", func(f *DatabaseDataEnrollmentConfirmation) { f.CertificateSHA256[0] ^= 1 }},
		{"other certificate", func(f *DatabaseDataEnrollmentConfirmation) { f.CertificateSPKISHA256[0] ^= 1 }},
		{"other assignment enrollment", func(f *DatabaseDataEnrollmentConfirmation) { f.Assignment.EnrollmentGeneration = uuid.NewString() }},
		{"no WAL proof", func(f *DatabaseDataEnrollmentConfirmation) { f.Assignment.WALGeneration = 0 }},
		{"stale proof", func(f *DatabaseDataEnrollmentConfirmation) { f.Assignment.ObservedAt = time.Now().Add(-time.Second) }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cfg.Confirm = func(_ context.Context, key dborderowner.Key) (DatabaseDataEnrollmentConfirmation, error) {
				if key != desired.Publication.Key {
					t.Fatalf("confirm queried another order: %+v", key)
				}
				fact := databaseDataEnrollmentFact(cfg, desired)
				if scenario.mutate != nil {
					scenario.mutate(&fact)
				}
				return fact, nil
			}
			if _, err := confirmDatabaseDataEnrollment(t.Context(), cfg, desired); (err == nil) != (scenario.mutate == nil) {
				t.Fatalf("unexpected confirmation result: %v", err)
			}
		})
	}
}

func TestOpenBaoNativeDatabaseDataEnrollment(t *testing.T) {
	t.Run("certificate", func(t *testing.T) { checkOpenBaoNativeDatabaseDataEnrollment(t, false) })
	t.Run("kubernetes", func(t *testing.T) { checkOpenBaoNativeDatabaseDataEnrollment(t, true) })
}

func checkOpenBaoNativeDatabaseDataEnrollment(t *testing.T, kubernetes bool) {
	t.Helper()
	var proxy string
	var kubeCA []byte
	var enableTokenReview func(dborderowner.OpenBaoDatabaseDataKubernetesIdentity) string
	var dataReviews *atomic.Int64
	if kubernetes {
		proxy, kubeCA, enableTokenReview, dataReviews = startDatabaseDataTokenReview(t)
	}
	bao, root, tlsCA := startNativeTLSBao(t, proxy)
	ctx := t.Context()
	cfg, desired := databaseDataEnrollmentFixture(bao.origin)
	cfg.TLSCA = tlsCA
	response, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerSPKISHA256 = sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	response.Body.Close()
	publication := &desired.Publication
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(publication.Enrollment.Generation, publication.Binding.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	var transportCertificate tls.Certificate
	configureKubernetes := func() {
		audience, err := dborderowner.OpenBaoDatabaseDataKubernetesAudience(publication.Enrollment.NamespaceID,
			publication.Enrollment.Generation, publication.Binding.SourceID)
		if err != nil {
			t.Fatal(err)
		}
		desired.Kubernetes = dborderowner.OpenBaoDatabaseDataKubernetesIdentity{Audience: audience, ServiceAccountUID: uuid.NewString(),
			KubernetesCASHA256: sha256.Sum256(cfg.KubernetesCA)}
	}
	var der []byte
	if kubernetes {
		cfg.KubernetesCA = kubeCA
		configureKubernetes()
	} else {
		var issuerID string
		cfg.Anchors, issuerID = nativeDatabaseEnrollmentCA(t, bao, root)
		certificate, private := nativeDatabaseEnrollmentCertificate(t, bao, root, issuerID, role)
		desired.CertificatePEM = certificate
		der = decodeKindPKIPEM(certificate, "CERTIFICATE")
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		desired.CertificateSPKISHA256 = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		transportCertificate = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
	}
	plan, err := planDatabaseDataEnrollment(cfg, desired)
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	for _, role := range []DatabaseEnrollmentKubernetesRole{issuers.policy, issuers.binding, plan.delegation.Reader, plan.delegation.Writer} {
		tokens[role.Audience] = databaseEnrollmentFixtureJWT(t, role.Audience)
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseEnrollmentTokenReview(t, tokens, reviewer, reviews))
	defer kube.Close()
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}
	write := func(path string, payload any) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	base := publication.Vault.Namespace + "/"
	namespacePath := databaseEnrollmentNamespacePath(publication.Vault.Namespace)
	write(namespacePath, map[string]any{"custom_metadata": map[string]string{"iori_database_generation": publication.Enrollment.Generation}})
	write(base+"sys/mounts/"+databaseBindingMount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	read := func(path string) map[string]any {
		t.Helper()
		data, err := bao.readDatabaseEnrollmentRecord(ctx, root, path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	publication.Enrollment.NamespaceID = read(namespacePath)["id"].(string)
	publication.Enrollment.MountAccessor = read(base + "sys/mounts/" + databaseBindingMount)["accessor"].(string)
	if kubernetes {
		configureKubernetes()
	}
	const dsn = "postgresql://fixture/primary"
	ca := string(tlsCA)
	path := publication.Binding.Reference.Path
	write(base+path, map[string]any{"options": map[string]int{"cas": 0}, "data": map[string]string{"ca": ca, "dsn": dsn}})
	write(base+path, map[string]any{"options": map[string]int{"cas": 1}, "data": map[string]string{"ca": "new-ca", "dsn": "postgresql://fixture/latest"}})
	write(base+cfg.VaultPathPrefix+"/other", map[string]any{"data": map[string]string{"dsn": "other"}})
	probes := provisionDatabaseDataRoundTripProbes(t, bao, root, *publication, role, kubernetes)
	if !kubernetes {
		if err := bao.call(ctx, http.MethodPost, "auth/token/revoke-self", root, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodGet, "sys/mounts", root, nil, nil); err == nil {
			t.Fatal("fixture root token remained active")
		}
	}
	cfg.KubernetesJWT = func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		if audience != "iori://kind/"+role || tokens[audience] == "" {
			return "", time.Time{}, errors.New("unexpected data enrollment audience")
		}
		current, err := confirmDatabaseDataEnrollment(ctx, cfg, desired)
		if err != nil || !current.Assignment.sameAssignment(before) {
			return "", time.Time{}, dborderowner.ErrUnavailable
		}
		return tokens[audience], current.Assignment.ValidUntil, nil
	}
	changeFact := func(f *DatabaseDataEnrollmentConfirmation) { f.Publication.Binding.Reference.Version = "2" }
	// The test supplies independent publication and assignment confirmation.
	cfg.Confirm = func(_ context.Context, key dborderowner.Key) (DatabaseDataEnrollmentConfirmation, error) {
		if key != publication.Key {
			return DatabaseDataEnrollmentConfirmation{}, dborderowner.ErrDenied
		}
		fact := databaseDataEnrollmentFact(cfg, desired)
		if changeFact != nil {
			changeFact(&fact)
		}
		return fact, nil
	}
	if entry, err := ReconcileBaoDatabaseDataEnrollment(ctx, cfg, desired); err == nil || entry.SourceID != "" || reviews.Load() != 0 {
		t.Fatalf("unconfirmed publication performed OpenBao authentication: %d reviews, %v", reviews.Load(), err)
	}
	changeFact = nil
	entry, err := ReconcileBaoDatabaseDataEnrollment(ctx, cfg, desired)
	var certificateHash [sha256.Size]byte
	if !kubernetes {
		certificateHash = sha256.Sum256(der)
	}
	if err != nil || entry.SourceID != publication.Binding.SourceID || entry.Enrollment != publication.Enrollment ||
		entry.Kubernetes != desired.Kubernetes || entry.CertificateSHA256 != certificateHash || entry.TokenTTL != 5*time.Second || reviews.Load() != 4 {
		t.Fatalf("data reader was not enrolled through the controller's four scoped sessions: %+v, %d reviews, %v", entry, reviews.Load(), err)
	}
	if repeated, err := ReconcileBaoDatabaseDataEnrollment(ctx, cfg, desired); err != nil || repeated != entry {
		t.Fatalf("retry did not recover the confirmed profile: %+v, %v", repeated, err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil || bytes.Contains(encoded, []byte("-----BEGIN")) {
		t.Fatal("enrollment receipt contains certificate material")
	}
	if kubernetes {
		if _, found := read(base + "sys/auth")[databaseDataCertMount+"/"]; found {
			t.Fatal("Kubernetes data enrollment installed the legacy certificate auth mount")
		}
		dataJWT := enableTokenReview(entry.Kubernetes)
		tokenSource := func(_ context.Context, pin dborderowner.OpenBaoDatabaseDataFencePin) (string, time.Time, error) {
			if pin.Enrollment != entry || pin.Role != role {
				return "", time.Time{}, dborderowner.ErrDenied
			}
			return dataJWT, time.Now().Add(time.Minute), nil
		}
		checkDatabaseDataRoundTrip(t, bao, cfg, *publication, entry, role, transportCertificate, probes, dsn, ca, tokenSource)
		if got := dataReviews.Load(); got != 2 {
			t.Fatalf("expected one TokenReview per fenced Kubernetes data login, got %d", got)
		}
		replacement := entry.Kubernetes
		replacement.ServiceAccountUID = uuid.NewString()
		jwt := enableTokenReview(replacement)
		body, err := json.Marshal(map[string]string{"role": role, "jwt": jwt})
		if err != nil {
			t.Fatal(err)
		}
		var unauthorized databaseDataFixtureToken
		loginPath := base + "auth/" + dborderowner.OpenBaoDatabaseDataKubernetesMount + "/login"
		if err := bao.call(ctx, http.MethodPost, loginPath, "", body, &unauthorized); err != nil ||
			unauthorized.Auth.Token == "" || dataReviews.Load() != 3 {
			t.Fatalf("could not authenticate the replacement account in the native fixture: %v", err)
		}
		if err := bao.call(ctx, http.MethodGet, base+path+"?version=1", unauthorized.Auth.Token, nil, nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatal("a replacement account with the same name received the registered account's data ACL")
		}
		return
	}

	transport := bao.http.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{transportCertificate}
	login := baoClient{origin: bao.origin, http: &http.Client{Transport: transport, Timeout: time.Second}}
	defer login.http.CloseIdleConnections()
	loginPath := base + "auth/" + databaseDataCertMount + "/login"
	loginBody, _ := json.Marshal(map[string]string{"name": role})
	loginToken := func() string {
		t.Helper()
		var raw struct {
			Auth struct {
				Token  string   `json:"client_token"`
				Entity string   `json:"entity_id"`
				Policy []string `json:"policies"`
				Uses   int      `json:"num_uses"`
			} `json:"auth"`
		}
		if err := login.call(ctx, http.MethodPost, loginPath, "", loginBody, &raw); err != nil || raw.Auth.Token == "" ||
			raw.Auth.Entity != entry.EntityID || len(raw.Auth.Policy) != 1 || raw.Auth.Policy[0] != role || raw.Auth.Uses != 1 {
			t.Fatalf("certificate login did not use exact one-use role: %v", err)
		}
		return raw.Auth.Token
	}
	if err := bao.call(ctx, http.MethodGet, base+cfg.VaultPathPrefix+"/other", loginToken(), nil, nil); err == nil {
		t.Fatal("database certificate read a different binding")
	}
	token := loginToken()
	data, err := bao.readDatabaseEnrollmentRecord(ctx, token, base+path+"?version=1")
	fields, _ := data["data"].(map[string]any)
	if err != nil || fields["dsn"] != dsn || fields["ca"] != ca {
		t.Fatalf("one-use credential could not read the published database version: %v", err)
	}
	if err := bao.call(ctx, http.MethodGet, base+path+"?version=1", token, nil, nil); err == nil {
		t.Fatal("database credential was accepted after its one use")
	}
	t.Run("production data issuer and reader", func(t *testing.T) {
		checkDatabaseDataRoundTrip(t, bao, cfg, *publication, entry, role, transport.TLSClientConfig.Certificates[0], probes, dsn, ca, nil)
	})
}

func databaseDataEnrollmentFixture(origin string) (DatabaseDataEnrollmentReconcileConfig, DatabaseDataEnrollmentDesired) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	a := scope.Address
	const request = "primary"
	cfg := DatabaseDataEnrollmentReconcileConfig{Scope: scope, OpenBaoOrigin: origin, VaultPathPrefix: databaseBindingMount + "/data/orders",
		ServerSPKISHA256: sha256.Sum256([]byte("server key pin"))}
	source := databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, request)
	publication := dborderowner.Publication{
		Key: dborderowner.Key{Scope: scope, RequestID: request}, AttemptID: uuid.NewString(),
		Resources: dborderowner.Resources{ClusterID: "cluster", NamespaceUID: uuid.NewString(), DatabaseClusterUID: uuid.NewString(),
			DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{
			Path: cfg.VaultPathPrefix + "/" + source, Version: "1"}},
		Vault: vaultkv.Endpoint{Origin: origin, Namespace: databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID),
			KVMount: databaseBindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		Enrollment:     databaseidentity.OpenBaoEnrollment{Generation: uuid.NewString(), NamespaceID: "native", MountAccessor: "kv_fixture"},
		SourceRevision: "1", SourceDigest: "sha256:" + strings.Repeat("a", 64), EvidenceDigest: "sha256:" + strings.Repeat("b", 64),
		PublishedAt: time.Now().UTC().Add(-time.Minute),
	}
	return cfg, DatabaseDataEnrollmentDesired{Publication: publication}
}

func databaseDataEnrollmentFact(cfg DatabaseDataEnrollmentReconcileConfig, desired DatabaseDataEnrollmentDesired) DatabaseDataEnrollmentConfirmation {
	now := time.Now()
	var certificate [sha256.Size]byte
	if desired.CertificatePEM != "" {
		certificate = sha256.Sum256(decodeKindPKIPEM(desired.CertificatePEM, "CERTIFICATE"))
	}
	return DatabaseDataEnrollmentConfirmation{Publication: desired.Publication, ServerSPKISHA256: cfg.ServerSPKISHA256,
		CertificateSHA256: certificate, Kubernetes: desired.Kubernetes,
		CertificateSPKISHA256: desired.CertificateSPKISHA256, Assignment: DatabaseEnrollmentConfirmation{
			Scope: cfg.Scope, EnrollmentGeneration: desired.Publication.Enrollment.Generation, AssignmentID: "assignment",
			AssignmentGeneration: 3, AssignmentRevision: 2, WALGeneration: 1, ObservedAt: now, ValidUntil: now.Add(20 * time.Second),
		}}
}
