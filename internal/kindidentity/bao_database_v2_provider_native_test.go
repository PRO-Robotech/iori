// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoNativeDatabaseV2ProviderCredentials(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	auditConfig := filepath.Join(dir, "audit.hcl")
	auditFile := filepath.Join(dir, "audit.jsonl")
	audit := fmt.Sprintf("audit \"file\" %q {\n options {\n file_path = %q\n mode = \"0600\"\n log_raw = \"false\"\n hmac_accessor = \"true\"\n }\n}\n",
		databaseBindingAuditDevice, auditFile)
	if err := os.WriteFile(auditConfig, []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t, "-config="+auditConfig)
	work := newBaoDatabaseControllerTestWork()
	plan, err := planDatabaseKubernetesEnrollment(work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	tokens := make(map[string]databaseDataProbeReviewCredential)
	platform := FoundationAuditor()
	platformWriter := foundationRoleWriter()
	for _, audience := range []string{platform.Audience(), platformWriter.Audience(), issuers.policy.Audience, issuers.binding.Audience,
		plan.roles[databaseKubernetesReader].Audience, plan.roles[databaseKubernetesWriter].Audience} {
		tokens[audience] = databaseDataProbeReviewCredential{
			jwt: databaseEnrollmentFixtureJWT(t, audience), role: platform, uid: fixtureControllerUID,
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	controller := databaseOfferReaderIdentity()
	projected := func(audience string) string {
		return databaseOfferFixtureJWT(t, key, time.Now(), controller, audience, nil)
	}
	for _, audience := range []string{DatabaseOfferReaderAudience, DatabaseEnrollmentObserverAudience, DatabaseBindingAuditAudience} {
		tokens[audience] = databaseDataProbeReviewCredential{jwt: projected(audience), role: controller, uid: databaseTokenTestSAUID}
	}
	platformJWT := func(audience string) string {
		return databaseOfferFixtureJWT(t, key, time.Now(), platform, audience, func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = fixtureControllerUID
		})
	}
	tokens[DatabaseCurrentAuditAudience] = databaseDataProbeReviewCredential{
		jwt: platformJWT(DatabaseCurrentAuditAudience), role: platform, uid: fixtureControllerUID,
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(tokens, reviewer, reviews))
	defer kube.Close()
	kubeCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	kubeConfig := map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(kubeCA), "token_reviewer_jwt": reviewer,
		"disable_local_ca_jwt": true, "disable_iss_validation": true,
	}
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, kubeConfig); err != nil {
		t.Fatal(err)
	}
	auditor, writer := configureDatabaseV2AuditHashFixture(t, bao, root, kubeConfig, tokens)

	health, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	serverPin := sha256.Sum256(health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	wal := uint64(3)
	confirm := func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
		now := time.Now()
		return DatabaseEnrollmentConfirmation{
			Scope: scope, EnrollmentGeneration: generation, AssignmentID: "fixture-assignment",
			AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: wal,
			ObservedAt: now, ValidUntil: now.Add(dborderowner.DatabaseProviderProbeLifetime),
		}, nil
	}
	config := DatabaseEnrollmentReconcileConfig{
		OpenBaoOrigin: bao.origin, TLSCA: ca, ServerSPKISHA256: serverPin, Confirm: confirm,
		KubernetesJWT: func(ctx context.Context, role, audience string, _ DatabaseEnrollmentConfirmation) (string, time.Time, error) {
			token := tokens[audience]
			if audience != "iori://kind/"+role || token.role != platform {
				return "", time.Time{}, dborderowner.ErrDenied
			}
			return token.jwt, time.Now().Add(10 * time.Second), ctx.Err()
		},
	}
	enrollment, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatalf("the actual platform roles could not install the V2 enrollment: %v", err)
	}
	mount := t.TempDir()
	observer := DatabaseEnrollmentObserverLogin{
		OpenBaoOrigin: bao.origin, ServerSPKISHA256: serverPin, PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID,
		OpenBaoCAFile: filepath.Join(mount, "root.pem"), KubernetesTokenFile: filepath.Join(mount, "api"), ReaderTokenFile: filepath.Join(mount, "observer"),
	}
	offerPath, auditPath := filepath.Join(mount, "offer"), filepath.Join(mount, "audit")
	writeDatabaseTokenFixture(t, observer.OpenBaoCAFile, string(ca))
	writeDatabaseTokenFixture(t, observer.KubernetesTokenFile, projected(kubernetesIssuer))
	writeDatabaseTokenFixture(t, observer.ReaderTokenFile, tokens[DatabaseEnrollmentObserverAudience].jwt)
	writeDatabaseTokenFixture(t, offerPath, tokens[DatabaseOfferReaderAudience].jwt)
	writeDatabaseTokenFixture(t, auditPath, tokens[DatabaseBindingAuditAudience].jwt)
	verified, err := observer.readKubernetesEnrollment(ctx, enrollment.Scope, enrollment.Generation)
	if err != nil {
		t.Fatalf("independent V2 readback: %v", err)
	}
	source := dbordereffect.OpenBaoAuditSource{
		Vault:    vaultkv.Endpoint{Origin: bao.origin, Namespace: enrollment.Namespace, KVMount: enrollment.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		DeviceID: databaseBindingAuditDevice, DeviceEpoch: kindPKITestID(72), NamespaceID: enrollment.NamespaceID, MountAccessor: enrollment.BindingAccessor,
	}
	query := dbordereffect.OpenBaoProviderEnrollmentQuery{Scope: enrollment.Scope, Class: spec.DatabaseClassPostgresSmall,
		Audit: source, VaultPathPrefix: databaseBindingMount + "/data/orders", Generation: enrollment.Generation, ServerSPKI: serverPin}
	assignment, err := confirm(ctx, enrollment.Scope, enrollment.Generation)
	if err != nil {
		t.Fatal(err)
	}
	report := BaoDatabaseEnrollmentReportRequest{Version: enrollment.Version, Nonce: kindPKITestID(71),
		Receipt: enrollment, OpenBaoServerSPKISHA256: serverPin, Assignment: assignment}
	report.FoundationAudit = readDatabaseFoundationAuditWitness(ctx, auditor, testAgentRoleWriter(writer), auditFile, report)
	if !report.FoundationAudit.Available || !report.Valid(time.Now()) {
		t.Fatal("the native platform auditor did not supply a scoped report witness")
	}
	provider, err := newBaoDatabaseV2ProviderCredentials(BaoDatabaseV2ProviderCredentialsConfig{
		Enrollment: verified.Receipt, Query: query, Observer: observer, OfferTokenFile: offerPath, AuditTokenFile: auditPath, Confirm: confirm,
		ConfirmFoundation: func(context.Context, dbordereffect.OpenBaoProviderEnrollmentQuery, [sha256.Size]byte, DatabaseEnrollmentConfirmation) (BaoDatabaseFoundationAuditWitness, error) {
			return report.FoundationAudit, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	epoch := verifyNativeV2ProviderProbeRoutes(t, bao, provider, query)
	verifyNativeV2IssuerAuditCredential(t, provider, work.PublicationKeys[0], query)
	currentAudit := DatabaseCurrentBindingLogin{Purpose: DatabaseCurrentBindingAudit, ActorUID: fixtureControllerUID,
		Projection: DatabaseOfferReadConfig{OpenBaoOrigin: bao.origin, OpenBaoCAFile: observer.OpenBaoCAFile, PodName: observer.PodName, PodUID: observer.PodUID,
			KubernetesTokenFile: filepath.Join(mount, "platform-api"), OfferTokenFile: filepath.Join(mount, "platform-audit")}}
	writeDatabaseTokenFixture(t, currentAudit.Projection.KubernetesTokenFile, platformJWT(kubernetesIssuer))
	writeDatabaseTokenFixture(t, currentAudit.Projection.OfferTokenFile, tokens[DatabaseCurrentAuditAudience].jwt)
	verifyNativeV2CurrentAuditCredential(t, bao, currentAudit, work.PublicationKeys[0], query)
	probe := newNativeV2ProviderProbe(t, provider, ca, query, epoch)
	current, err := probe.AttestSource(ctx, source)
	if err != nil || current.Audit != source || current.Enrollment.MountAccessor != enrollment.BindingAccessor ||
		current.Enrollment.NamespaceID != enrollment.NamespaceID || !current.ExpiresAt.After(current.MeasuredAt) {
		t.Fatalf("the production provider probe could not confirm live V2 authorization: %v", err)
	}
	changedEpoch := "hmac-sha256:" + strings.Repeat("0", 64)
	if _, err := newNativeV2ProviderProbe(t, provider, ca, query, changedEpoch).AttestSource(ctx, source); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("an audit epoch drift was accepted: %v", err)
	}
	previousWAL := wal
	confirmDrift := func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
		current, err := confirm(ctx, scope, generation)
		wal++
		return current, err
	}
	provider.confirm = confirmDrift
	if observed, err := provider.ConfirmEnrollment(ctx, query); err == nil || observed.ValidUntil != (time.Time{}) {
		t.Fatal("a provider observation crossed a WAL change")
	}
	provider.confirm = confirm
	wal = previousWAL

	header := dbordereffect.OpenBaoEffectAuditHeaderPath()
	if err := bao.call(ctx, http.MethodPost, header, root, []byte(`{"hmac":false}`), nil); err != nil {
		t.Fatal(err)
	}
	report.FoundationAudit = readDatabaseFoundationAuditWitness(ctx, auditor, testAgentRoleWriter(writer), auditFile, report)
	if report.FoundationAudit.Available || report.FoundationAudit.ValidUntil() != (time.Time{}) {
		t.Fatal("the actual audit header drift produced a usable witness")
	}
	if credential, err := provider.Credential(ctx, query, databaseBindingAuditHashPath, ""); err == nil || credential.Token != "" {
		t.Fatal("the credential source accepted an unavailable foundation witness")
	}
	if err := bao.call(ctx, http.MethodPost, header, root, []byte(`{"hmac":true}`), nil); err != nil {
		t.Fatal(err)
	}
	report.FoundationAudit = readDatabaseFoundationAuditWitness(ctx, auditor, testAgentRoleWriter(writer), auditFile, report)
	if !report.FoundationAudit.Available {
		t.Fatal("the native platform auditor did not observe the repaired header")
	}

	// Alter the provider issuer's real role while the tenant mounts remain
	// valid. The Offer authorization must fail before attesting the provider.
	var parameters map[string]string
	if err := json.Unmarshal(issuers.binding.RoleBody, &parameters); err != nil {
		t.Fatal(err)
	}
	parameters["token_ttl"] = "29s"
	different, err := json.Marshal(parameters)
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, issuers.binding.RolePath, root, different, nil); err != nil {
		t.Fatal(err)
	}
	if observed, err := provider.ConfirmEnrollment(ctx, query); err == nil || !observed.ValidUntil.IsZero() {
		t.Fatal("the provider accepted a changed Kubernetes issuer")
	}
}

func verifyNativeV2CurrentAuditCredential(t *testing.T, bao baoClient, owner DatabaseCurrentBindingLogin, key dborderowner.Key,
	query dbordereffect.OpenBaoProviderEnrollmentQuery,
) {
	t.Helper()
	address := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	target := DatabaseCurrentBindingTarget{Order: dborderowner.EffectOrder{Key: key, AttemptID: kindPKITestID(78), DecisionID: kindPKITestID(79)},
		Vault: query.Audit.Vault, Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial",
			Reference: workloaddelivery.Reference{Path: query.VaultPathPrefix + "/" + source, Version: "1"}},
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: query.Generation, NamespaceID: query.Audit.NamespaceID, MountAccessor: query.Audit.MountAccessor},
		ServerSPKI: query.ServerSPKI}
	ctx := t.Context()
	native, err := owner.login(ctx, target, time.Now().Add(databaseOfferReaderTTL))
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodGet, dbordereffect.OpenBaoAuditDevicesPath, native.Token, nil, nil); err == nil ||
		!strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("the current audit credential reached global settings: %v", err)
	}
	native, err = owner.login(ctx, target, time.Now().Add(databaseOfferReaderTTL))
	if err != nil {
		t.Fatal(err)
	}
	hashes, err := hashDatabaseCurrentBinding(ctx, bao.origin, owner.Projection.OpenBaoCAFile, target.ServerSPKI, native, dbordereffect.OpenBaoCurrentHashInput{
		Query:       dbordereffect.OpenBaoCurrentHashQuery{Read: dbordereffect.OpenBaoBindingReadQuery{Source: query.Audit}},
		CreatedTime: "fixture-time", CA: "fixture-ca", DSN: "fixture-dsn",
	})
	if err != nil || hashes.CreatedTimeHash == "" || hashes.CAHash == "" || hashes.DSNHash == "" {
		t.Fatalf("the native audit authority did not hash the three inputs: %v", err)
	}
	if err := bao.call(ctx, http.MethodPost, native.Path, native.Token, []byte(`{"input":"fixture"}`), nil); err == nil ||
		!strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("the audit capability was usable after the three permitted hashes: %v", err)
	}
}

func configureDatabaseV2AuditHashFixture(t *testing.T, bao baoClient, root string, kubeConfig map[string]any,
	tokens map[string]databaseDataProbeReviewCredential,
) (platformKubernetesSession, *http.Client) {
	t.Helper()
	ctx := t.Context()
	write := func(path string, value any) {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	write("sys/auth/"+FoundationAuthMount, map[string]string{"type": "kubernetes"})
	write(FoundationKubernetesConfigPath, kubeConfig)
	write(dbordereffect.OpenBaoEffectAuditHeaderPath(), map[string]bool{"hmac": true})
	policy, err := databaseBindingAuditHashPolicy()
	if err != nil {
		t.Fatal(err)
	}
	hashPolicyPath := "sys/policies/acl/" + DatabaseBindingAuditRole
	write(hashPolicyPath, map[string]string{"policy": policy})
	currentPolicyPath := "sys/policies/acl/" + databaseCurrentAuditRole
	write(currentPolicyPath, map[string]string{"policy": policy})
	currentAudit, _ := databaseCurrentBindingProfileFor(DatabaseCurrentBindingAudit)
	writer, auditor, hash := foundationRoleWriter(), FoundationAuditor(), databaseBindingAuditHashIdentity()
	writerPolicy, err := foundationRoleWriterPolicy(writer, databaseKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	write(writerPolicy.path, writerPolicy.data)
	for _, step := range foundationRoleWrites(auditor, []foundationACLRule{
		{path: hashPolicyPath}, {path: hash.Path()},
		{path: currentPolicyPath}, {path: currentAudit.identity.Path()},
		{path: dbordereffect.OpenBaoAuditDevicesPath, capabilities: `"read", "sudo"`},
		{path: dbordereffect.OpenBaoEffectAuditHeaderPath(), capabilities: `"read", "sudo"`},
	}) {
		write(step.path, step.data)
	}
	writerRole := foundationAuthRoleWrite(writer)
	write(writerRole.path, writerRole.data)
	origin, err := url.Parse(bao.origin)
	if err != nil {
		t.Fatal(err)
	}
	newAgent := func(role FoundationRole) *http.Client {
		t.Helper()
		credential := tokens[role.Audience()]
		body, err := json.Marshal(map[string]string{"role": role.Name, "jwt": credential.jwt})
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Auth struct {
				Token string `json:"client_token"`
			} `json:"auth"`
		}
		if err := bao.call(ctx, http.MethodPost, "auth/"+FoundationAuthMount+"/login", "", body, &result); err != nil || result.Auth.Token == "" {
			t.Fatalf("native platform role login failed: %v", err)
		}
		return &http.Client{Transport: nativeAuditHashAgent{origin: origin, transport: bao.http.Transport, token: result.Auth.Token}}
	}
	readAgent, writeAgent := newAgent(auditor), newAgent(writer)
	credential := tokens[auditor.Audience()]
	token, until, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", credential.jwt,
		credential.uid, auditor, FoundationTokenTTLSeconds*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	session := platformKubernetesSession{bao: bao, token: token, until: until}
	if err := createBaoFoundationRoleWithParameters(ctx, readAgent, hash.Path(), databaseBindingAuditHashParameters()); err == nil {
		t.Fatal("the read-only platform principal created a hash role")
	}
	foreign := databaseBindingAuditHashParameters()
	foreign["bound_service_account_names"] = "foreign"
	if err := createBaoFoundationRoleWithParameters(ctx, writeAgent, hash.Path(), foreign); err == nil {
		t.Fatal("the platform writer created a hash role for a different ServiceAccount")
	}
	for range 2 {
		if err := reconcileDatabaseBindingAuditHashRole(ctx, session, testAgentRoleWriter(writeAgent)); err != nil {
			t.Fatalf("the installed platform role grant did not converge: %v", err)
		}
	}
	return session, writeAgent
}

type nativeAuditHashAgent struct {
	origin    *url.URL
	transport http.RoundTripper
	token     string
}

func (a nativeAuditHashAgent) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "http" || request.URL.Host != "localhost" || request.Header.Get("X-Vault-Request") != "true" ||
		request.Header.Get("X-Vault-Token") != "" || a.origin.Hostname() != "127.0.0.1" || a.origin.Scheme != "https" {
		return nil, errors.New("unexpected native platform Agent transport")
	}
	r := request.Clone(request.Context())
	r.URL.Scheme, r.URL.Host, r.Host = a.origin.Scheme, a.origin.Host, a.origin.Host
	r.Header.Set("X-Vault-Token", a.token)
	return a.transport.RoundTrip(r)
}

func verifyNativeV2ProviderProbeRoutes(t *testing.T, bao baoClient, provider *BaoDatabaseV2ProviderCredentials,
	query dbordereffect.OpenBaoProviderEnrollmentQuery,
) string {
	t.Helper()
	ctx := t.Context()
	mountPath := "sys/mounts/" + databaseBindingMount
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace
	for _, route := range []struct{ namespace, path, foreign string }{
		{parent, provider.namespacePath, provider.namespacePath + "-foreign"},
		{query.Audit.Vault.Namespace, mountPath, "sys/mounts/" + databasePrimaryMount},
	} {
		credential, err := provider.Credential(ctx, query, route.path, route.namespace)
		if err != nil || credential.Path != route.path || credential.Namespace != route.namespace {
			t.Fatalf("the exact metadata route did not receive a credential: %v", err)
		}
		if err := bao.call(ctx, http.MethodGet, route.namespace+"/"+route.path, credential.Token, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodGet, route.namespace+"/"+route.foreign, credential.Token, nil, nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("metadata credential read a neighboring route: %v", err)
		}
	}
	for _, alter := range []func(*dbordereffect.OpenBaoProviderEnrollmentQuery){
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Generation = kindPKITestID(73) },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Audit.NamespaceID = "elsewhere" },
		func(q *dbordereffect.OpenBaoProviderEnrollmentQuery) { q.Audit.DeviceID = "elsewhere" },
	} {
		foreign := query
		alter(&foreign)
		if credential, err := provider.Credential(ctx, foreign, databaseBindingAuditHashPath, ""); !errors.Is(err, dborderowner.ErrDenied) || credential.Token != "" {
			t.Fatal("a changed native pin received an audit credential")
		}
	}
	if _, err := provider.Credential(ctx, query, dbordereffect.OpenBaoAuditDevicesPath, ""); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("the credential source admitted global audit metadata")
	}
	hash, err := provider.Credential(ctx, query, databaseBindingAuditHashPath, "")
	if err != nil || hash.Namespace != "" || hash.Path != databaseBindingAuditHashPath ||
		!time.Now().Before(hash.ExpiresAt) || hash.ExpiresAt.After(time.Now().Add(databaseOfferReaderTTL)) {
		t.Fatalf("unexpected audit hash credential: %v", err)
	}
	for _, forbidden := range []struct{ method, path, status string }{
		{http.MethodGet, dbordereffect.OpenBaoAuditDevicesPath, "403"},
		{http.MethodGet, dbordereffect.OpenBaoEffectAuditHeaderPath(), "403"},
		{http.MethodPost, "sys/audit-hash/foreign", "403"},
		{http.MethodPost, parent + "/" + databaseBindingAuditHashPath, "400"},
		{http.MethodGet, query.Audit.Vault.Namespace + "/" + databaseBindingMount + "/data/foreign", "403"},
	} {
		if err := bao.call(ctx, forbidden.method, forbidden.path, hash.Token, []byte(`{"input":"fixture"}`), nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP "+forbidden.status) {
			t.Fatalf("the audit credential reached a forbidden API route: %v", err)
		}
	}
	var reply struct {
		Data struct {
			Hash string `json:"hash"`
		} `json:"data"`
	}
	body, err := json.Marshal(map[string]string{"input": dbordereffect.OpenBaoBindingAuditEpochInput(query.Audit)})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, hash.Path, hash.Token, body, &reply); err != nil || reply.Data.Hash == "" {
		t.Fatalf("the native audit hash was unavailable: %v", err)
	}
	return reply.Data.Hash
}

func verifyNativeV2IssuerAuditCredential(t *testing.T, provider *BaoDatabaseV2ProviderCredentials, key dborderowner.Key,
	query dbordereffect.OpenBaoProviderEnrollmentQuery,
) {
	t.Helper()
	address := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	names, err := dbordereffect.DatabaseEnrollmentNames(key.Scope, query.Generation)
	if err != nil {
		t.Fatal(err)
	}
	role, err := names.OrderName(source)
	if err != nil {
		t.Fatal(err)
	}
	native := dbordereffect.OpenBaoBindingNativeEnrollment{
		Role: role, Policy: role, ValidUntil: time.Now().Add(time.Second),
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: query.Generation, NamespaceID: query.Audit.NamespaceID, MountAccessor: query.Audit.MountAccessor},
		Query: dbordereffect.OpenBaoBindingIssuanceQuery{Source: query.Audit, Claim: dbordereffect.OpenBaoBindingClaim{
			Target: dbordereffect.OpenBaoBindingTarget{Vault: query.Audit.Vault, Binding: dborderowner.Binding{
				SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{Path: query.VaultPathPrefix + "/" + source, Version: "1"}}},
			Request: dborderowner.EffectRequest{RequestID: kindPKITestID(75), Intent: dborderowner.EffectIntent{
				Operation: dborderowner.CreateBinding, Order: dborderowner.EffectOrder{Key: key, AttemptID: kindPKITestID(76), DecisionID: kindPKITestID(77)}}},
		}},
	}
	credential, err := provider.AuditCredential(t.Context(), native)
	if err != nil || credential.Path != databaseBindingAuditHashPath || credential.Namespace != "" || credential.ExpiresAt.After(native.ValidUntil) {
		t.Fatalf("the native issuer did not receive its exact root audit hash credential: %v", err)
	}
	native.Query.Claim.Request.Intent.Order.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if credential, err := provider.AuditCredential(t.Context(), native); !errors.Is(err, dborderowner.ErrDenied) || credential.Token != "" {
		t.Fatal("a foreign order received an audit hash credential")
	}
}

func newNativeV2ProviderProbe(t *testing.T, credentials *BaoDatabaseV2ProviderCredentials, ca []byte,
	query dbordereffect.OpenBaoProviderEnrollmentQuery, epoch string,
) *dbordereffect.OpenBaoProviderProbe {
	t.Helper()
	pool, err := openBaoCARoots(ca, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	broker := dbordereffect.OpenBaoBrokerConfig{Scope: query.Scope, Vault: query.Audit.Vault, VaultPathPrefix: query.VaultPathPrefix,
		RootCAs: pool, ServerSPKISHA256: query.ServerSPKI, Timeout: 3 * time.Second,
		AuditClock: dbordereffect.OpenBaoAuditClockPolicy{Source: query.Audit}}
	issuer := dbordereffect.OpenBaoBindingNativeIssuerConfig{Scope: query.Scope, Audit: query.Audit,
		VaultPathPrefix: query.VaultPathPrefix, ServerSPKISHA256: query.ServerSPKI, AuditDevicePath: databaseBindingAuditDevice, AuditEpochHMAC: epoch}
	enrollment := dbordereffect.OpenBaoBindingEnrollmentReaderConfig{Scope: query.Scope, Audit: query.Audit, VaultPathPrefix: query.VaultPathPrefix,
		Generation: query.Generation, EnvironmentScoped: true, ServerSPKISHA256: query.ServerSPKI}
	probe, err := dbordereffect.NewOpenBaoProviderProbe(broker, issuer, enrollment, dbordereffect.OpenBaoProviderProbeAuthorities{
		Credential: credentials.Credential, ConfirmEnrollment: credentials.ConfirmEnrollment,
	})
	if err != nil {
		t.Fatal(err)
	}
	return probe
}
