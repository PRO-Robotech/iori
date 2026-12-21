// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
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

func TestCurrentBindingUsesOnlyItsProjectedRoleAndGrant(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []DatabaseCurrentBindingPurpose{DatabaseCurrentBindingValues, DatabaseCurrentBindingMetadata} {
		t.Run(string(purpose), func(t *testing.T) {
			profile, _ := databaseCurrentBindingProfileFor(purpose)
			path := filepath.Join(t.TempDir(), "audience-token")
			login := DatabaseCurrentBindingLogin{Purpose: purpose, ActorUID: databaseTokenTestSAUID,
				Projection: DatabaseCurrentBindingProjection{PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID, AudienceTokenFile: path}}
			deadline := time.Now().Add(time.Minute)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			now := time.Now().Truncate(time.Second)
			makeJWT := func(change func(map[string]any)) string {
				return databaseOfferFixtureJWT(t, key, now, profile.identity, profile.audience, change)
			}
			accept := func(want string, until time.Time) {
				t.Helper()
				writeDatabaseTokenFixture(t, path, want)
				got, expiry, err := login.projectedRoleToken(ctx, profile)
				if err != nil || got != want || !expiry.Equal(until) {
					t.Fatalf("projected credential or deadline mismatch: %v", err)
				}
			}
			accept(makeJWT(nil), deadline)
			for _, tc := range []struct {
				name   string
				change func(map[string]any)
			}{
				{"kubernetes-api", func(claims map[string]any) { claims["aud"] = []string{kubernetesIssuer} }},
				{"extra-audience", func(claims map[string]any) { claims["aud"] = []string{profile.audience, kubernetesIssuer} }},
				{"issuer", func(claims map[string]any) { claims["iss"] = "https://another.invalid" }},
				{"subject", func(claims map[string]any) { claims["sub"] = "system:serviceaccount:prt-iori:other" }},
				{"pod", func(claims map[string]any) {
					claims["kubernetes.io"].(map[string]any)["pod"].(map[string]string)["uid"] = databaseTokenTestSAUID
				}},
				{"recreated-service-account", func(claims map[string]any) {
					claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = databaseTokenTestPodUID
				}},
				{"expired", func(claims map[string]any) { claims["exp"] = now.Unix() }},
				{"long-lived", func(claims map[string]any) { claims["exp"] = now.Add(11 * time.Minute).Unix() }},
			} {
				writeDatabaseTokenFixture(t, path, makeJWT(tc.change))
				got, expiry, err := login.projectedRoleToken(ctx, profile)
				if !errors.Is(err, dborderowner.ErrDenied) || got != "" || !expiry.IsZero() {
					t.Errorf("expected denial for %s", tc.name)
				}
			}
			rotated := now.Add(25 * time.Second)
			accept(makeJWT(func(claims map[string]any) { claims["exp"] = rotated.Unix() }), rotated)
		})
	}
}

func TestOpenBaoNativeDatabaseInitialBindingEnrollment(t *testing.T) {
	const device = "initial-binding-audit"
	directory := t.TempDir()
	auditConfig := filepath.Join(directory, "audit.hcl")
	audit := fmt.Sprintf("audit \"file\" %q {\n options {\n file_path = %q\n log_raw = \"false\"\n hmac_accessor = \"true\"\n }\n}\n",
		device, filepath.Join(directory, "audit.jsonl"))
	if err := os.WriteFile(auditConfig, []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t, "-config="+auditConfig)
	ctx := t.Context()
	work := newBaoDatabaseControllerTestWork()
	key := work.PublicationKeys[0]
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	env, err := planDatabaseKubernetesEnrollment(work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatal(err)
	}
	platform := FoundationAuditor()
	tokens := make(map[string]databaseDataProbeReviewCredential)
	addPlatform := func(roles ...DatabaseEnrollmentKubernetesRole) {
		for _, role := range roles {
			tokens[role.Audience] = databaseDataProbeReviewCredential{
				jwt: databaseEnrollmentFixtureJWT(t, role.Audience), role: platform, uid: fixtureControllerUID,
			}
		}
	}
	addPlatform(issuers.policy, issuers.binding, env.roles[0], env.roles[1])
	readerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	actor := databaseOfferReaderIdentity()
	observerJWT := databaseOfferFixtureJWT(t, readerKey, time.Now(), actor, DatabaseEnrollmentObserverAudience, nil)
	tokens[DatabaseEnrollmentObserverAudience] = databaseDataProbeReviewCredential{jwt: observerJWT, role: actor, uid: databaseTokenTestSAUID}
	current := make(map[DatabaseCurrentBindingPurpose]DatabaseCurrentBindingLogin)
	for i, purpose := range [...]DatabaseCurrentBindingPurpose{DatabaseCurrentBindingValues, DatabaseCurrentBindingMetadata} {
		profile, _ := databaseCurrentBindingProfileFor(purpose)
		uid := kindPKITestID(50 + i)
		makeJWT := func(audience string) string {
			return databaseOfferFixtureJWT(t, readerKey, time.Now(), profile.identity, audience, func(claims map[string]any) {
				claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = uid
			})
		}
		dir := t.TempDir()
		projected := DatabaseCurrentBindingProjection{OpenBaoOrigin: bao.origin, PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID,
			OpenBaoCAFile: filepath.Join(dir, "root.pem"), AudienceTokenFile: filepath.Join(dir, "reader")}
		jwt := makeJWT(profile.audience)
		tokens[profile.audience] = databaseDataProbeReviewCredential{jwt: jwt, role: profile.identity, uid: uid}
		writeDatabaseTokenFixture(t, projected.OpenBaoCAFile, string(ca))
		writeDatabaseTokenFixture(t, projected.AudienceTokenFile, jwt)
		current[purpose] = DatabaseCurrentBindingLogin{Projection: projected, Purpose: purpose, ActorUID: uid}
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	handler := new(atomic.Pointer[http.HandlerFunc])
	refreshReview := func() {
		review := databaseDataProbeTokenReview(maps.Clone(tokens), reviewer, reviews)
		handler.Store(&review)
	}
	refreshReview()
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handler.Load())(w, r)
	}))
	defer kube.Close()
	kubeCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	if err := bao.configureDatabaseEnrollmentDelegationIssuer(ctx, root, map[string]any{
		"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(kubeCA), "token_reviewer_jwt": reviewer,
		"disable_local_ca_jwt": true, "disable_iss_validation": true,
	}); err != nil {
		t.Fatal(err)
	}

	health, err := bao.http.Get(bao.origin + "/v1/sys/health")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	serverPin := sha256.Sum256(health.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	confirmScope := func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
		now := time.Now()
		return DatabaseEnrollmentConfirmation{
			Scope: scope, EnrollmentGeneration: generation, AssignmentID: "fixture-assignment",
			AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3,
			ObservedAt: now, ValidUntil: now.Add(dborderowner.DatabaseProviderProbeLifetime),
		}, nil
	}
	platformJWT := func(ctx context.Context, role, audience string, _ DatabaseEnrollmentConfirmation) (string, time.Time, error) {
		credential := tokens[audience]
		if audience != "iori://kind/"+role || credential.jwt == "" || credential.role != platform {
			return "", time.Time{}, dborderowner.ErrDenied
		}
		return credential.jwt, time.Now().Add(10 * time.Second), ctx.Err()
	}
	scopeConfig := DatabaseEnrollmentReconcileConfig{
		OpenBaoOrigin: bao.origin, TLSCA: ca, ServerSPKISHA256: serverPin, Confirm: confirmScope, KubernetesJWT: platformJWT,
	}
	scopeReceipt, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, scopeConfig, work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatalf("could not install the Environment: %v", err)
	}

	const prefix = databaseBindingMount + "/data/orders"
	a := work.Scope.Address
	source := databaseidentity.SourceID(work.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
	digest := "sha256:" + strings.Repeat("a", 64)
	entry := DatabaseInitialBindingEnrollment{
		Order: dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
			Key: key, AttemptID: kindPKITestID(25), DecisionID: kindPKITestID(26), Class: spec.DatabaseClassPostgresSmall, ControllerSubjectID: "service_account:controller",
			AssignmentGeneration: 1, SpecRevision: 2, SpecDigest: digest, ProtectedTargetsDigest: digest,
		}, EvidenceDigest: digest, AcceptedAt: time.Now().UTC()},
		Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{Path: prefix + "/" + source, Version: "1"}},
		Vault:   vaultkv.Endpoint{Origin: bao.origin, Namespace: scopeReceipt.Namespace, KVMount: scopeReceipt.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		OpenBao: databaseidentity.OpenBaoEnrollment{Generation: scopeReceipt.Generation, NamespaceID: scopeReceipt.NamespaceID, MountAccessor: scopeReceipt.BindingAccessor},
	}
	plan, err := planDatabaseInitialBinding(bao.origin, prefix, entry)
	if err != nil {
		t.Fatal(err)
	}
	addPlatform(plan.delegation.Reader, plan.delegation.Writer)
	refreshReview()

	accepted := false
	config := DatabaseInitialBindingReconcileConfig{OpenBaoOrigin: bao.origin, VaultPathPrefix: prefix, TLSCA: ca, ServerSPKISHA256: serverPin,
		Confirm: func(ctx context.Context, asked dborderowner.Key) (DatabaseInitialBindingConfirmation, error) {
			if asked != key || !accepted {
				return DatabaseInitialBindingConfirmation{}, dborderowner.ErrDenied
			}
			assignment, err := confirmScope(ctx, asked.Scope, entry.OpenBao.Generation)
			assignment.WorkloadServiceAccountID = "sva00000000000000001"
			assignment.WorkloadClientID = "soc00000000000000001"
			return DatabaseInitialBindingConfirmation{WriterSessionID: kindPKITestID(27), Assignment: assignment, Enrollment: entry}, err
		}}
	tokenSource := func(reader, writer DatabaseEnrollmentKubernetesRole, confirm func(context.Context) (DatabaseEnrollmentConfirmation, error)) DatabaseEnrollmentKubernetesJWT {
		return func(ctx context.Context, role, audience string, before DatabaseEnrollmentConfirmation) (string, time.Time, error) {
			switch role {
			case issuers.policy.Name, issuers.binding.Name, reader.Name, writer.Name:
			default:
				return "", time.Time{}, dborderowner.ErrDenied
			}
			current, err := confirm(ctx)
			if err != nil || !before.sameAssignment(current) {
				return "", time.Time{}, dborderowner.ErrDenied
			}
			return platformJWT(ctx, role, audience, before)
		}
	}
	count := reviews.Load()
	if found, err := reconcileDatabaseInitialBinding(ctx, config, key, tokenSource); err == nil || found.Role != "" || reviews.Load() != count {
		t.Fatal("an unaccepted order reached native authentication")
	}
	accepted = true
	receipt, err := reconcileDatabaseInitialBinding(ctx, config, key, tokenSource)
	if err != nil || receipt.Role != plan.name || receipt.Policy != plan.name {
		t.Fatalf("could not install the literal first-write role and policy: %v", err)
	}
	if again, err := reconcileDatabaseInitialBinding(ctx, config, key, tokenSource); err != nil || again != receipt {
		t.Fatalf("retry changed the first-write enrollment: %v", err)
	}
	mount := t.TempDir()
	login := DatabaseEnrollmentObserverLogin{OpenBaoOrigin: bao.origin, ServerSPKISHA256: serverPin,
		PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID, OpenBaoCAFile: filepath.Join(mount, "root.pem"),
		KubernetesTokenFile: filepath.Join(mount, "api"), ReaderTokenFile: filepath.Join(mount, "reader")}
	writeDatabaseTokenFixture(t, login.OpenBaoCAFile, string(ca))
	writeDatabaseTokenFixture(t, login.KubernetesTokenFile, databaseOfferFixtureJWT(t, readerKey, time.Now(), actor, kubernetesIssuer, nil))
	writeDatabaseTokenFixture(t, login.ReaderTokenFile, observerJWT)
	credential, err := newBaoDatabaseInitialBindingCredentials(BaoDatabaseInitialBindingCredentialsConfig{
		Login: login, VaultPathPrefix: prefix, Confirm: config.Confirm,
	}, entry)
	if err != nil {
		t.Fatal(err)
	}
	target := DatabaseCurrentBindingTarget{
		Order: dborderowner.EffectOrder{Key: key, AttemptID: entry.Order.AttemptID, DecisionID: entry.Order.DecisionID},
		Vault: entry.Vault, Binding: entry.Binding, Enrollment: entry.OpenBao, ServerSPKI: serverPin,
	}
	checkNativeCurrentBindingReads(t, bao, current, target, false)
	checkNativeInitialBindingIssuer(t, bao, root, device, credential, plan, serverPin, ca)
	checkNativeCurrentBindingReads(t, bao, current, target, true)

	policyPath, _ := plan.recordPaths()
	bad := []byte(`{"policy":"path \"sys/mounts\" { capabilities = [\"read\"] }","cas":"1","cas_required":true}`)
	if err := bao.call(ctx, http.MethodPost, policyPath, root, bad, nil); err != nil {
		t.Fatal(err)
	}
	if found, err := reconcileDatabaseInitialBinding(ctx, config, key, tokenSource); !errors.Is(err, dborderowner.ErrDenied) || found.Role != "" {
		t.Fatalf("native policy drift was accepted: %v", err)
	}
}

func checkNativeCurrentBindingReads(t *testing.T, bao baoClient, owners map[DatabaseCurrentBindingPurpose]DatabaseCurrentBindingLogin,
	target DatabaseCurrentBindingTarget, committed bool,
) {
	t.Helper()
	ctx := t.Context()
	expiry := func() time.Time { return time.Now().Add(databaseOfferReaderTTL) }
	for purpose, owner := range owners {
		path, err := ValidateDatabaseCurrentBindingTarget(target, purpose)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := owner.login(ctx, target, expiry())
		if err != nil || credential.Path != path || credential.Namespace != target.Vault.Namespace || credential.ExpiresAt.After(expiry()) {
			t.Fatalf("the exact reader role could not log in: %s, %v", purpose, err)
		}
		route := credential.Namespace + "/" + credential.Path
		err = bao.call(ctx, http.MethodGet, route, credential.Token, nil, nil)
		if committed && err != nil || !committed && (err == nil || !strings.HasSuffix(err.Error(), "HTTP 404")) {
			t.Fatalf("unexpected current binding response with committed=%t: %s, %v", committed, purpose, err)
		}
		if err := bao.call(ctx, http.MethodGet, route, credential.Token, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("a current token could read twice: %s, %v", purpose, err)
		}
		other := purpose
		if purpose == DatabaseCurrentBindingValues {
			other = DatabaseCurrentBindingMetadata
		} else {
			other = DatabaseCurrentBindingValues
		}
		credential, err = owner.login(ctx, target, expiry())
		if err != nil {
			t.Fatal(err)
		}
		otherPath, err := ValidateDatabaseCurrentBindingTarget(target, other)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodGet, target.Vault.Namespace+"/"+otherPath, credential.Token, nil, nil); err == nil ||
			!strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("the current reader reached another owner's route: %s, %v", purpose, err)
		}
		target.Order.DecisionID = kindPKITestID(62)
		if credential, err := owner.login(ctx, target, expiry()); err == nil || credential.Token != "" {
			t.Fatalf("a different decision obtained a current reader token: %s", purpose)
		}
		target.Order.DecisionID = kindPKITestID(26)
	}
}

func checkNativeInitialBindingIssuer(t *testing.T, bao baoClient, root, device string, credentials *BaoDatabaseInitialBindingCredentials,
	plan databaseInitialBindingPlan, serverPin [sha256.Size]byte, ca []byte,
) {
	t.Helper()
	ctx := t.Context()
	entry := plan.enrollment
	digest := "sha256:" + strings.Repeat("a", 64)
	query := dbordereffect.OpenBaoBindingIssuanceQuery{
		Source: dbordereffect.OpenBaoAuditSource{Vault: entry.Vault, NamespaceID: entry.OpenBao.NamespaceID, MountAccessor: entry.OpenBao.MountAccessor,
			DeviceID: device, DeviceEpoch: kindPKITestID(28)},
		Claim: dbordereffect.OpenBaoBindingClaim{
			Target: dbordereffect.OpenBaoBindingTarget{Vault: entry.Vault, Binding: entry.Binding},
			Request: dborderowner.EffectRequest{RequestID: kindPKITestID(27), Intent: dborderowner.EffectIntent{
				Operation: dborderowner.CreateBinding, Principal: "system:serviceaccount:prt-iori:iori-controller", PrincipalUID: kindPKITestID(29),
				ProviderPlanDigest: digest, TargetDigest: digest, PlanDigest: digest, BindingPayloadDigest: digest,
				Order: dborderowner.EffectOrder{Key: entry.Order.Key, AttemptID: entry.Order.AttemptID, DecisionID: entry.Order.DecisionID}}},
		},
	}
	lease := dbordereffect.OpenBaoBindingEnrollmentLease{
		Query: query, Role: plan.name, Policy: plan.name, Generation: entry.OpenBao.Generation, ServerSPKISHA256: serverPin, ValidUntil: time.Now().Add(time.Minute),
	}
	if _, err := credentials.ReadCredential(ctx, lease, entry.Binding.Reference.Path); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("the control plane granted a KV data read")
	}
	native := dbordereffect.OpenBaoBindingNativeEnrollment{
		Query: query, Role: lease.Role, Policy: lease.Policy, Enrollment: entry.OpenBao, ValidUntil: lease.ValidUntil,
	}
	foreign := native
	foreign.Query.Claim.Request.Intent.Order.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if _, err := credentials.CreateCredential(ctx, foreign); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("a foreign order obtained an issuance credential")
	}
	checkNativeInitialBindingMintLimits(t, bao, root, credentials, native)

	pins, err := openBaoCARoots(ca, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	reader, err := dbordereffect.NewOpenBaoBindingEnrollmentReader(dbordereffect.OpenBaoBindingEnrollmentReaderConfig{
		Scope: entry.Order.Key.Scope, Audit: query.Source, VaultPathPrefix: credentials.cfg.VaultPathPrefix,
		Generation: entry.OpenBao.Generation, EnvironmentScoped: true, RootCAs: pins, ServerSPKISHA256: serverPin,
		LeasePublicKey: public, Timeout: 3 * time.Second, ExpectedBinding: func(key dborderowner.Key) (dborderowner.Binding, error) {
			if key != entry.Order.Key {
				return dborderowner.Binding{}, dborderowner.ErrDenied
			}
			return entry.Binding, nil
		},
		ReadLease: func(_ context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error) {
			signed := lease
			signed.Query = query
			signed.IssuedAt = time.Now().UTC()
			signed.ValidUntil = signed.IssuedAt.Add(5 * time.Second)
			body, err := dbordereffect.OpenBaoBindingEnrollmentLeaseProofBody(signed)
			if err != nil {
				return dbordereffect.OpenBaoBindingEnrollmentLease{}, nil, err
			}
			return signed, ed25519.Sign(private, body), nil
		}, ReadCredential: credentials.ReadCredential,
	})
	if err != nil {
		t.Fatal(err)
	}
	audit, epoch := nativeInitialBindingAuditCredential(t, bao, root, device, query.Source)
	nativeIssuer, err := dbordereffect.NewOpenBaoBindingNativeIssuer(dbordereffect.OpenBaoBindingNativeIssuerConfig{
		Scope: entry.Order.Key.Scope, Audit: query.Source, VaultPathPrefix: credentials.cfg.VaultPathPrefix,
		EnvironmentScoped: true, ScalarTokenCreate: true, Generation: entry.OpenBao.Generation, AuditDevicePath: device, AuditEpochHMAC: epoch,
		RootCAs: pins, ServerSPKISHA256: serverPin, Timeout: 5 * time.Second, TokenTTL: 10 * time.Second,
		VerifyEnrollment: func(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingNativeEnrollment, error) {
			proof, err := reader.ReadRolePolicyMount(ctx, query)
			if err != nil {
				return dbordereffect.OpenBaoBindingNativeEnrollment{}, err
			}
			return dbordereffect.OpenBaoBindingNativeEnrollment{
				Query: query, Role: proof.Lease.Role, Policy: proof.Lease.Policy, Enrollment: proof.Enrollment, ValidUntil: proof.Lease.ValidUntil,
			}, nil
		},
		CreateCredential: credentials.CreateCredential, LookupCredential: credentials.LookupCredential,
		AuditCredential: func(context.Context, dbordereffect.OpenBaoBindingNativeEnrollment) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			return audit, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mint := func(claim dbordereffect.OpenBaoBindingClaim) dbordereffect.OpenBaoBindingCredential {
		t.Helper()
		attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		deadline, _ := attempt.Deadline()
		credential, issuance, err := nativeIssuer.Issue(attempt, claim)
		if err != nil {
			t.Fatalf("production native scoped issuer failed: %v", err)
		}
		if credential.Token == "" || credential.Claim != claim || issuance.Query.Claim != claim ||
			issuance.Enrollment != entry.OpenBao || issuance.AccessorHash == "" || issuance.CorrelationHash == "" ||
			!credential.ExpiresAt.Equal(issuance.ExpiresAt) || issuance.ExpiresAt.After(deadline) {
			t.Fatal("the production native issuer did not attest a bounded token for the exact order")
		}
		return credential
	}

	data := []byte(`{"options":{"cas":0},"data":{"dsn":"synthetic-dsn","ca":"synthetic-ca"}}`)
	path := entry.Vault.Namespace + "/" + entry.Binding.Reference.Path
	bounded := mint(query.Claim)
	if err := bao.call(ctx, http.MethodPost, path+"-other", bounded.Token, data, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("the native token reached a neighboring KV path: %v", err)
	}
	claim := query.Claim
	claim.Request.RequestID = kindPKITestID(30)
	credential := mint(claim)
	if err := bao.call(ctx, http.MethodPost, path, credential.Token, data, nil); err != nil {
		t.Fatalf("the exact token failed its initial CAS: %v", err)
	}
	if err := bao.call(ctx, http.MethodPost, path, credential.Token, data, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatalf("the one-use token allowed a second write: %v", err)
	}
	short, cancelShort := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancelShort()
	claim.Request.RequestID = kindPKITestID(31)
	if credential, issuance, err := nativeIssuer.Issue(short, claim); err == nil || credential.Token != "" || issuance.AccessorHash != "" {
		t.Fatal("the native issuer released a token for a sub-second permit")
	}
}

func checkNativeInitialBindingMintLimits(t *testing.T, bao baoClient, root string, credentials *BaoDatabaseInitialBindingCredentials,
	native dbordereffect.OpenBaoBindingNativeEnrollment,
) {
	t.Helper()
	issuer, err := credentials.CreateCredential(t.Context(), native)
	if err != nil {
		t.Fatalf("no exact issuance route: %v", err)
	}
	exact := map[string]string{
		"policies": native.Policy, "ttl": "5s", "explicit_max_ttl": "5s", "type": "service",
		"num_uses": "1", "renewable": "false", "no_default_policy": "true",
	}
	exactBody, err := json.Marshal(exact)
	if err != nil {
		t.Fatal(err)
	}
	sibling := dbordereffect.DatabaseEnrollmentParentNamespace + "/initial-binding-sibling"
	path, _ := strings.CutPrefix(sibling, dbordereffect.DatabaseEnrollmentParentNamespace+"/")
	if err := bao.call(t.Context(), http.MethodPost, dbordereffect.DatabaseEnrollmentParentNamespace+"/sys/namespaces/"+path, root, []byte(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	foreign := issuer
	foreign.Namespace = sibling
	if status := postNativeInitialBindingFixture(t, bao, foreign, exactBody, nil); status != http.StatusForbidden {
		t.Fatalf("the issuer reached a sibling OpenBao namespace: HTTP %d", status)
	}
	foreign = issuer
	foreign.Path += "-other"
	if status := postNativeInitialBindingFixture(t, bao, foreign, exactBody, nil); status != http.StatusForbidden {
		t.Fatalf("the issuer reached a neighboring token role: HTTP %d", status)
	}
	for _, mismatch := range []struct {
		field string
		value string
	}{
		{"policies", native.Policy + ",default"}, {"ttl", "31s"}, {"explicit_max_ttl", "31s"},
		{"type", "batch"}, {"num_uses", "0"}, {"no_default_policy", "false"}, {"renewable", "true"}, {"entity_alias", "other"},
	} {
		wrong := maps.Clone(exact)
		wrong[mismatch.field] = mismatch.value
		body, err := json.Marshal(wrong)
		if err != nil {
			t.Fatal(err)
		}
		if status := postNativeInitialBindingFixture(t, bao, issuer, body, nil); status != http.StatusForbidden {
			t.Fatalf("the issuer accepted %s outside its literal profile: HTTP %d", mismatch.field, status)
		}
	}
}

func nativeInitialBindingAuditCredential(t *testing.T, bao baoClient, root, device string,
	source dbordereffect.OpenBaoAuditSource,
) (dbordereffect.OpenBaoBindingNativeRequestCredential, string) {
	t.Helper()
	ctx := t.Context()
	path := "sys/audit-hash/" + device
	const name = "initial-binding-audit-credential"
	policy, err := json.Marshal(map[string]string{"policy": fmt.Sprintf("path %q { capabilities = [\"update\"] }", path)})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, "sys/policies/acl/"+name, root, policy, nil); err != nil {
		t.Fatal(err)
	}
	var native struct {
		Auth struct {
			Token string `json:"client_token"`
			TTL   int    `json:"lease_duration"`
		} `json:"auth"`
	}
	mint, err := json.Marshal(map[string]any{"policies": []string{name}, "ttl": "20s", "renewable": false, "no_default_policy": true})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := bao.call(ctx, http.MethodPost, "auth/token/create", root, mint, &native); err != nil || native.Auth.Token == "" || native.Auth.TTL != 20 {
		t.Fatalf("the dedicated native audit credential was unavailable: %v", err)
	}
	var audited struct {
		Data struct {
			Hash string `json:"hash"`
		} `json:"data"`
	}
	input, err := json.Marshal(map[string]string{"input": dbordereffect.OpenBaoBindingAuditEpochInput(source)})
	if err != nil {
		t.Fatal(err)
	}
	if err := bao.call(ctx, http.MethodPost, path, native.Auth.Token, input, &audited); err != nil || audited.Data.Hash == "" {
		t.Fatalf("the native audit salt epoch was unavailable: %v", err)
	}
	return dbordereffect.OpenBaoBindingNativeRequestCredential{
		Token: native.Auth.Token, Path: path, ExpiresAt: started.Add(time.Duration(native.Auth.TTL) * time.Second),
	}, audited.Data.Hash
}

func postNativeInitialBindingFixture(t *testing.T, bao baoClient, credential dbordereffect.OpenBaoBindingNativeRequestCredential, body []byte, out any) int {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bao.origin+"/v1/"+credential.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Vault-Namespace", credential.Namespace)
	request.Header.Set("X-Vault-Token", credential.Token)
	response, err := bao.http.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if out != nil && response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(out); err != nil {
			t.Fatal("could not decode native initial binding issuance")
		}
	}
	return response.StatusCode
}
