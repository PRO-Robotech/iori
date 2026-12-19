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
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestBaoDatabaseDataPKIPlan(t *testing.T) {
	f := newDatabaseDataCertificateFixture(t)
	id := kindPKITestID(40)
	const accessor = "auth_kubernetes_ab1234cd"
	alias := "{{identity.entity.aliases." + accessor + ".metadata.service_account_name}}"
	plan, err := PlanBaoDatabaseDataPKI(f.publication, id, []byte(f.anchors["root.crt"]), accessor)
	if err != nil {
		t.Fatal(err)
	}
	role := f.certificate.Spec.CommonName
	wantName := f.certificate.Spec.IssuerRef.Name
	vault := plan.Issuer.Spec.Vault
	auth := vault.Auth.Kubernetes
	if plan.Issuer.Metadata.Name != wantName || plan.Issuer.Metadata.Namespace != "prt-iori" || plan.Issuer.Kind != "Issuer" ||
		vault.Server != f.publication.Vault.Origin || vault.Path != "pki-d5-binding-client/sign/"+role ||
		string(vault.CABundle) != f.anchors["root.crt"] || auth.Role != wantName || auth.ServiceAccountRef.Name != role ||
		auth.MountPath != "/v1/auth/k8s-kind" || plan.Signer.Audience != "vault://prt-iori/"+wantName ||
		plan.Signer.RolePath != "auth/k8s-kind/role/"+wantName || plan.PKIRolePath != "pki-d5-binding-client/roles/"+role {
		t.Fatal("unexpected namespaced issuer identity or scope")
	}
	if plan.PKIRoleParameters["issuer_ref"] != id || plan.PKIRoleParameters["allowed_domains"] != alias || plan.PKIRoleParameters["allowed_domains_template"] != "true" ||
		plan.PKIRoleParameters["key_bits"] != "256" || plan.PKIRoleParameters["key_type"] != "ec" ||
		plan.PKIRoleParameters["client_flag"] != "true" || plan.PKIRoleParameters["server_flag"] != "false" ||
		plan.PKIRoleParameters["use_csr_sans"] != "false" || plan.PKIRoleParameters["use_csr_common_name"] != "false" {
		t.Fatal("unexpected client certificate constraints")
	}
	signerACL := databaseDataPKITestACL(t, plan.Signer.PolicyBody)
	signTemplate := databaseDataPKIMount + "/sign/" + alias
	if len(signerACL) != 2 || !slices.Equal(signerACL[signTemplate].Capabilities, []string{"update"}) ||
		!slices.Equal(signerACL["sys/health"].Capabilities, []string{"read"}) ||
		!slices.Contains(signerACL[signTemplate].Required, "common_name") ||
		!reflect.DeepEqual(signerACL[signTemplate].Allowed["alt_names"], []any{""}) ||
		!reflect.DeepEqual(signerACL[signTemplate].Allowed["exclude_cn_from_sans"], []any{"true"}) {
		t.Fatal("signer ACL is not bound to the Kubernetes identity template")
	}
	readACL := databaseDataPKITestACL(t, plan.Controller.Reader.PolicyBody)
	writeACL := databaseDataPKITestACL(t, plan.Controller.Writer.PolicyBody)
	if len(writeACL) != 2 || plan.Controller.Reader.Audience == plan.Controller.Writer.Audience ||
		len(readACL[plan.Signer.PolicyPath].Capabilities) != 1 || readACL[plan.Signer.PolicyPath].Capabilities[0] != "read" {
		t.Fatal("controller must only read the fixed signer policy")
	}
	for path, grant := range writeACL {
		if path != databaseDataPKIMount+"/roles/db-data-*" && path != "auth/"+FoundationAuthMount+"/role/bao-db-data-*" {
			t.Fatalf("unexpected dynamic writer path %s", path)
		}
		if len(grant.Required) == 0 || len(grant.Allowed) == 0 || slices.Contains(grant.Capabilities, "sudo") || slices.Contains(grant.Capabilities, "read") {
			t.Fatalf("unconstrained issuance writer %s", path)
		}
	}
	for _, bad := range []string{"", "auth_kubernetes_", "auth_kubernetes_*/sign", "auth_cert_deadbeef"} {
		if _, err := PlanBaoDatabaseDataPKI(f.publication, id, []byte(f.anchors["root.crt"]), bad); err == nil {
			t.Fatal("invalid auth accessor accepted")
		}
	}
	admitted := plan.Issuer
	admitted.Metadata.UID, admitted.Metadata.ResourceVersion, admitted.Metadata.Generation = kindPKITestID(42), "1", 1
	raw, err := json.Marshal(admitted)
	if err != nil || ValidateBaoDatabaseDataPKIIssuer(plan, raw) != nil {
		t.Fatal("exact namespaced Issuer did not survive native wire validation")
	}
	changed := bytes.Replace(raw, []byte(`"vault":{`), []byte(`"vault":{"namespace":"other",`), 1)
	if ValidateBaoDatabaseDataPKIIssuer(plan, changed) == nil {
		t.Fatal("unexpected OpenBao namespace in the Issuer was accepted")
	}
	other := f.publication
	other.Enrollment.Generation = kindPKITestID(41)
	next, err := PlanBaoDatabaseDataPKI(other, id, []byte(f.anchors["root.crt"]), accessor)
	if err != nil || next.Issuer.Metadata.Name == wantName || !reflect.DeepEqual(next.Controller, plan.Controller) || next.Signer.PolicyPath != plan.Signer.PolicyPath ||
		next.Issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name == role ||
		next.Signer.RolePath == plan.Signer.RolePath || next.PKIRolePath == plan.PKIRolePath {
		t.Fatal("a replaced enrollment chose the previous native issuer identity")
	}
	other.Key.RequestID = "different-order"
	if _, err := PlanBaoDatabaseDataPKI(other, id, []byte(f.anchors["root.crt"]), accessor); err == nil {
		t.Fatal("issuer plan accepted an order with another order's binding")
	}
}

func databaseDataPKITestACL(t *testing.T, raw []byte) map[string]databaseEnrollmentACL {
	t.Helper()
	var policy struct{ Policy string }
	var document struct {
		Path map[string]databaseEnrollmentACL
	}
	if json.Unmarshal(raw, &policy) != nil || json.Unmarshal([]byte(policy.Policy), &document) != nil {
		t.Fatal("invalid planned native policy")
	}
	return document.Path
}

func TestOpenBaoNativeDatabaseDataPKI(t *testing.T) {
	bao, fixtureRoot, tlsCA := startDatabaseEnrollmentBaoWithCA(t)
	anchors, issuerID := nativeDatabaseEnrollmentCA(t, bao, fixtureRoot)
	ctx := t.Context()
	_, desired := databaseDataEnrollmentFixture(bao.origin)
	p := desired.Publication
	if err := bao.writeKindPKI(ctx, fixtureRoot, "sys/auth/"+FoundationAuthMount, map[string]any{"type": "kubernetes"}, nil); err != nil {
		t.Fatal(err)
	}
	mounted, err := bao.readDatabaseEnrollmentRecord(ctx, fixtureRoot, "sys/mounts/auth/"+FoundationAuthMount)
	if err != nil {
		t.Fatal(err)
	}
	accessor := databaseEnrollmentMountAccessor(mounted, "kubernetes", "auth_kubernetes_")
	plan, err := PlanBaoDatabaseDataPKI(p, issuerID, tlsCA, accessor)
	if err != nil {
		t.Fatal(err)
	}
	readerJWT := databaseEnrollmentFixtureJWT(t, plan.Controller.Reader.Audience)
	writerJWT := databaseEnrollmentFixtureJWT(t, plan.Controller.Writer.Audience)
	controller := FoundationAuditor()
	signer := FoundationRole{Name: plan.Signer.Name, Namespace: plan.Issuer.Metadata.Namespace, ServiceAccount: plan.Issuer.Spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name}
	const signerUID = "41468abc-569f-4ca5-b20a-f5ee1e658f18"
	signerJWT := databaseDataPKITestSignerJWT(t, signer, signerUID, plan.Signer.Audience)
	actors := map[string]databaseDataPKITestActor{
		plan.Controller.Reader.Audience: {identity: controller, uid: fixtureControllerUID, token: readerJWT},
		plan.Controller.Writer.Audience: {identity: controller, uid: fixtureControllerUID, token: writerJWT},
		plan.Signer.Audience:            {identity: signer, uid: signerUID, token: signerJWT},
	}
	var reviews atomic.Int64
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var review struct {
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" ||
			r.Header.Get("Authorization") != "Bearer fixture-reviewer" || json.NewDecoder(r.Body).Decode(&review) != nil ||
			len(review.Spec.Audiences) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		actor := actors[review.Spec.Audiences[0]]
		if actor.token == "" || actor.token != review.Spec.Token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
			"status": map[string]any{"authenticated": true, "audiences": review.Spec.Audiences, "user": map[string]string{
				"username": "system:serviceaccount:" + actor.identity.Namespace + ":" + actor.identity.ServiceAccount, "uid": actor.uid,
			}},
		})
	}))
	defer kube.Close()
	write := func(token, path string, data any, result any) error {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return bao.call(ctx, http.MethodPost, path, token, body, result)
	}
	// Only the bootstrap configures the two static controller sessions
	// and the alias-bound signer policy. Reconciliation has no ACL writes.
	if err := write(fixtureRoot, FoundationKubernetesConfigPath, map[string]any{"kubernetes_host": kube.URL,
		"kubernetes_ca_cert": kindPKIPublicPEM(kube.Certificate()), "token_reviewer_jwt": "fixture-reviewer",
		"disable_local_ca_jwt": true, "disable_iss_validation": true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := bao.prepareDatabaseDataPKIDelegation(ctx, fixtureRoot, anchors); err != nil {
		t.Fatal(err)
	}
	response, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	serverPin := sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	response.Body.Close()
	cfg := BaoDatabaseDataPKIConfig{Scope: p.Key.Scope, OpenBaoOrigin: bao.origin, TLSCA: tlsCA, Anchors: anchors,
		D5IssuerID: issuerID, KubernetesAccessor: accessor, ServerSPKISHA256: serverPin}
	const shortObservationTTL = 750 * time.Millisecond
	confirmed := true
	slow, expireFinal := false, false
	confirmations := 0
	var firstUntil time.Time
	cfg.Confirm = func(ctx context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
		if !confirmed || key != p.Key {
			return BaoDatabaseDataPKIConfirmation{}, nil
		}
		confirmations++
		if slow && confirmations > 1 {
			timer := time.NewTimer(300 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return BaoDatabaseDataPKIConfirmation{}, ctx.Err()
			case <-timer.C:
			}
		}
		now := time.Now()
		until := now.Add(10 * time.Second)
		if slow {
			until = now.Add(shortObservationTTL)
		}
		if confirmations == 1 {
			firstUntil = until
		}
		if expireFinal && confirmations == 5 {
			until = now.Add(-time.Millisecond)
		}
		return BaoDatabaseDataPKIConfirmation{Publication: p, ServerSPKISHA256: serverPin, Assignment: DatabaseEnrollmentConfirmation{
			Scope: p.Key.Scope, EnrollmentGeneration: p.Enrollment.Generation, AssignmentID: "fixture-assignment",
			AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3, ObservedAt: now, ValidUntil: until,
		}}, nil
	}
	checked, err := bao.verifyDatabasePlatformReader(ctx, anchors, readerJWT, time.Now().Add(10*time.Second))
	if err != nil || checked.IssuerID != issuerID || checked.KubernetesAccessor != accessor || !reflect.DeepEqual(checked.Controller, plan.Controller) {
		t.Fatalf("read-only installation verification failed: %v", err)
	}
	if _, err := bao.verifyDatabasePlatformReader(ctx, anchors, writerJWT, time.Now().Add(10*time.Second)); err == nil {
		t.Fatal("a writer audience was accepted for the read-only audit")
	}
	rootDir := t.TempDir()
	readerPath, writerPath := filepath.Join(rootDir, "reader"), filepath.Join(rootDir, "writer")
	writeDatabaseTokenFixture(t, readerPath, readerJWT)
	writeDatabaseTokenFixture(t, writerPath, writerJWT)
	source := &BaoDatabaseEnrollmentTokenSource{
		issuer: "https://fixture.kubernetes",
		pod:    databaseTokenBinding{Name: "platform-controller-1", UID: "a493135b-7740-4ad1-8309-3db7dc4af61c"},
	}
	loginCalls := 0
	expireLogin := false
	cfg.KubernetesJWT = func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		loginCalls++
		var path string
		switch {
		case role == plan.Controller.Reader.Name && audience == plan.Controller.Reader.Audience:
			path = readerPath
		case role == plan.Controller.Writer.Name && audience == plan.Controller.Writer.Audience:
			path = writerPath
		default:
			t.Fatal("unexpected native controller login")
		}
		fact, err := confirmDatabaseDataPKI(ctx, cfg, p)
		if err != nil || !fact.sameAssignment(before) {
			return "", time.Time{}, errDatabaseDataPKI
		}
		token, until, err := source.enrollmentCredential(ctx, path, audience, fact.ValidUntil)
		if expireLogin {
			until = time.Now().Add(-time.Millisecond)
		}
		return token, until, err
	}
	for attempt := range 2 {
		slow = attempt == 1
		confirmations = 0
		result, err := ReconcileBaoDatabaseDataPKI(ctx, cfg, p)
		if err != nil || !reflect.DeepEqual(plan, result) {
			for _, path := range []string{plan.PKIRolePath, plan.Signer.PolicyPath, plan.Signer.RolePath} {
				record, readErr := bao.readDatabaseEnrollmentRecord(ctx, fixtureRoot, path)
				t.Logf("native PKI record %s present=%t readback error=%v", path, record != nil, readErr)
			}
			t.Fatalf("scoped native PKI installation or retry failed: %v", err)
		}
		if slow && (confirmations < 5 || time.Now().Before(firstUntil)) {
			t.Fatalf("retry did not outlast the first observation with fresh confirmations: %d", confirmations)
		}
	}
	slow = false
	confirmed = false
	if _, err := ReconcileBaoDatabaseDataPKI(ctx, cfg, p); err == nil || loginCalls != 4 {
		t.Fatal("unconfirmed publication opened a native controller session")
	}
	confirmed = true
	confirmations, expireFinal = 0, true
	if result, err := ReconcileBaoDatabaseDataPKI(ctx, cfg, p); err == nil || !reflect.DeepEqual(result, BaoDatabaseDataPKIPlan{}) {
		t.Fatal("a completed PKI enrollment was returned with expired final authority")
	}
	confirmations, expireFinal, expireLogin = 0, false, true
	reviewsBefore := reviews.Load()
	if _, err := ReconcileBaoDatabaseDataPKI(ctx, cfg, p); err == nil || reviews.Load() != reviewsBefore {
		t.Fatal("expired login authority reached Kubernetes TokenReview")
	}
	expireLogin = false

	var signerLogin struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	authPath := "auth/" + FoundationAuthMount + "/login"
	if err := write("", authPath, map[string]string{"role": signer.Name, "jwt": writerJWT}, &signerLogin); err == nil {
		t.Fatal("controller credential obtained a cert-manager signing session")
	}
	if err := write("", authPath, map[string]string{"role": signer.Name, "jwt": signerJWT}, &signerLogin); err != nil || signerLogin.Auth.Token == "" {
		t.Fatalf("cert-manager actor could not obtain the exact signing grant: %v", err)
	}
	token := signerLogin.Auth.Token
	role, signPath := strings.TrimPrefix(plan.PKIRolePath, "pki-d5-binding-client/roles/"), plan.Issuer.Spec.Vault.Path
	key := kindPKITestKey(t)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: role}}, key)
	if err != nil {
		t.Fatal(err)
	}
	// cert-manager v1.21.3 internal/vault/vault.go sends strings for
	// all fields, including the empty SAN lists and exclude_cn_from_sans.
	body := map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		"common_name": role, "alt_names": "", "uri_sans": "", "ip_sans": "",
		"exclude_cn_from_sans": "true", "ttl": databaseDataCertificateDuration}
	var issued kindPKIResponse[kindPKIIssuerData]
	if err := write(token, signPath, body, &issued); err != nil {
		t.Fatal(err)
	}
	root, issuer := databaseDataCertificateAuthorities(anchors)
	leaf := verifiedDatabaseDataCertificateLeaf([]byte(issued.Data.Certificate), role, root, issuer, time.Now())
	if leaf == nil || !key.PublicKey.Equal(leaf.PublicKey) || len(issued.Data.PrivateKey) != 0 {
		t.Fatal("native certificate differs from the confirmed client profile")
	}
	if err := write(token, "pki-d5-binding-client/sign/foreign", body, nil); err == nil {
		t.Fatal("cert-manager signing grant reached a foreign PKI role")
	}
	body["alt_names"] = "another.example"
	if err := write(token, signPath, body, nil); err == nil {
		t.Fatal("cert-manager signing grant permitted an extra SAN")
	}
	body["alt_names"] = ""
	for _, name := range []string{"foreign", "db-data-another", "db-data-mail@" + role, role + "," + role} {
		body["common_name"] = name
		if err := write(token, signPath, body, nil); err == nil {
			t.Fatal("cert-manager signing grant permitted a foreign CN")
		}
	}

	// Deliberate drift of a fixture role must fail readback and must not be
	// overwritten by the controller's normal reconciliation.
	plan.PKIRoleParameters["server_flag"] = "true"
	if err := write(fixtureRoot, plan.PKIRolePath, plan.PKIRoleParameters, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ReconcileBaoDatabaseDataPKI(ctx, cfg, p); err == nil {
		t.Fatal("a drifted native role was adopted")
	}
	current, err := bao.readDatabaseEnrollmentRecord(ctx, fixtureRoot, plan.PKIRolePath)
	if err != nil || current["server_flag"] != true {
		t.Fatal("a conflicting PKI role was overwritten")
	}
}

type databaseDataPKITestActor struct {
	identity   FoundationRole
	uid, token string
}

func databaseDataPKITestSignerJWT(t *testing.T, signer FoundationRole, uid, audience string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := json.Marshal(map[string]any{
		"iss": "https://fixture.kubernetes", "sub": "system:serviceaccount:" + signer.Namespace + ":" + signer.ServiceAccount,
		"aud": []string{audience}, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": signer.Namespace,
			"serviceaccount": map[string]string{"name": signer.ServiceAccount, "uid": uid}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}
