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
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoNativeDatabaseKubernetesEnrollmentV2(t *testing.T) {
	bao, root, ca := startDatabaseEnrollmentBaoWithCA(t)
	ctx := t.Context()
	work := newBaoDatabaseControllerTestWork()
	plan, err := planDatabaseKubernetesEnrollment(work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatal(err)
	}
	foreignScope := work.Scope
	foreignScope.Address.EnvironmentID = "ien-00000000000000002"
	foreign, err := planDatabaseKubernetesEnrollment(foreignScope, kindPKITestID(11))
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	tokens := make(map[string]string)
	for _, role := range [...]DatabaseEnrollmentKubernetesRole{issuers.policy, issuers.binding, plan.roles[0], plan.roles[1], foreign.roles[0], foreign.roles[1]} {
		tokens[role.Audience] = databaseEnrollmentFixtureJWT(t, role.Audience)
	}
	readerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	actor := databaseOfferReaderIdentity()
	observerJWT := databaseOfferFixtureJWT(t, readerKey, time.Now(), actor, DatabaseEnrollmentObserverAudience, nil)
	tokens[DatabaseEnrollmentObserverAudience] = observerJWT
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseEnrollmentTokenReview(t, tokens, reviewer, reviews))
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

	var changeAfter int
	var confirmations int
	confirm := func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
		confirmations++
		wal := uint64(4)
		if changeAfter != 0 && confirmations > changeAfter {
			wal++
		}
		now := time.Now()
		return DatabaseEnrollmentConfirmation{
			Scope: scope, EnrollmentGeneration: generation, AssignmentID: "fixture-assignment",
			AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: wal,
			ObservedAt: now, ValidUntil: now.Add(dborderowner.DatabaseProviderProbeLifetime),
		}, nil
	}
	config := DatabaseEnrollmentReconcileConfig{OpenBaoOrigin: bao.origin, TLSCA: ca, ServerSPKISHA256: serverPin, Confirm: confirm,
		KubernetesJWT: func(ctx context.Context, role, audience string, _ DatabaseEnrollmentConfirmation) (string, time.Time, error) {
			if audience != "iori://kind/"+role || tokens[audience] == "" {
				t.Fatal("unexpected platform token audience")
			}
			return tokens[audience], time.Now().Add(10 * time.Second), ctx.Err()
		}}

	changeAfter = 1
	if receipt, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, foreign.scope, foreign.generation); err == nil || receipt.Version != 0 {
		t.Fatal("a different WAL generation was authorized")
	}
	if found, err := bao.readDatabaseEnrollmentRecord(ctx, root, foreign.roles[0].PolicyPath); err != nil || found != nil {
		t.Fatalf("the stale authorization reached a native policy write: %v", err)
	}
	confirmations, changeAfter = 0, 0
	if initial, err := bao.readDatabaseEnrollmentRecord(ctx, root, plan.namespacePath); err != nil || initial != nil {
		t.Fatalf("environment unexpectedly existed before reconciliation: %v", err)
	}
	first, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, plan.scope, plan.generation)
	if err != nil {
		t.Fatalf("first V2 enrollment: %v", err)
	}
	if first.Version != DatabaseEnrollmentKubernetesVersion || first.Kubernetes == nil || *first.Kubernetes != plan.manifest() ||
		first.IssuerSPKI != "" || first.Identities != nil || first.Namespace != plan.names.Namespace || confirmations < 10 {
		t.Fatal("the V2 enrollment receipt or WAL confirmations differ from the plan")
	}
	second, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, plan.scope, plan.generation)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("a retry did not recover the same native enrollment: %v", err)
	}
	confirmations, changeAfter = 0, 2
	if receipt, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, plan.scope, plan.generation); err == nil || receipt.Version != 0 || confirmations != 3 {
		t.Fatal("a different WAL generation at the closing read produced a receipt")
	}
	confirmations, changeAfter = 0, 0
	other, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, config, foreign.scope, foreign.generation)
	if err != nil || other.NamespaceID == first.NamespaceID || other.BindingAccessor == first.BindingAccessor {
		t.Fatalf("the second scope did not receive a separate native namespace and mount: %v", err)
	}

	mount := t.TempDir()
	observer := DatabaseEnrollmentObserverLogin{
		OpenBaoOrigin: bao.origin, ServerSPKISHA256: serverPin, PodName: databaseTokenTestPod, PodUID: databaseTokenTestPodUID,
		OpenBaoCAFile: filepath.Join(mount, "root.pem"), KubernetesTokenFile: filepath.Join(mount, "api"), ReaderTokenFile: filepath.Join(mount, "observer"),
	}
	writeDatabaseTokenFixture(t, observer.OpenBaoCAFile, string(ca))
	apiJWT := databaseOfferFixtureJWT(t, readerKey, time.Now(), actor, kubernetesIssuer, nil)
	writeDatabaseTokenFixture(t, observer.KubernetesTokenFile, apiJWT)
	writeDatabaseTokenFixture(t, observer.ReaderTokenFile, observerJWT)
	beforeReview := reviews.Load()
	readback, err := observer.readKubernetesEnrollment(ctx, plan.scope, plan.generation)
	if err != nil || !reflect.DeepEqual(readback.Receipt, first) || readback.OpenBaoServerSPKISHA256 != serverPin ||
		readback.IssuerSPKISHA256 != ([sha256.Size]byte{}) || reviews.Load() != beforeReview+1 {
		t.Fatalf("independent readback did not corroborate the V2 enrollment: %v", err)
	}
	verifyDatabaseKubernetesEnrollmentReportV2(t, readback, confirm)
	checkDatabaseKubernetesEnrollmentIsolation(t, bao, config, observer, plan, foreign)
	if err := bao.call(ctx, http.MethodPost, plan.names.Namespace+"/"+databaseBindingMount+"/config", root,
		[]byte(`{"cas_required":false}`), nil); err != nil {
		t.Fatal(err)
	}
	if observed, err := observer.readKubernetesEnrollment(ctx, plan.scope, plan.generation); !errors.Is(err, dborderowner.ErrDenied) || observed.Receipt.Version != 0 {
		t.Fatalf("independent observer accepted a different KV configuration: %v", err)
	}
}

func checkDatabaseKubernetesEnrollmentIsolation(t *testing.T, bao baoClient, config DatabaseEnrollmentReconcileConfig,
	observer DatabaseEnrollmentObserverLogin, plan, foreign databaseKubernetesEnrollmentPlan,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	readClient, read, _, err := observer.open(ctx, plan.roles[2])
	if err != nil {
		t.Fatal(err)
	}
	defer readClient.http.CloseIdleConnections()
	writer, _, err := bao.loginDatabaseEnrollment(ctx, config.KubernetesJWT, DatabaseEnrollmentConfirmation{}, plan.roles[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		method, path, token string
	}{
		{http.MethodGet, foreign.namespacePath, read},
		{http.MethodGet, foreign.roles[0].PolicyPath, read},
		{http.MethodGet, plan.names.Namespace + "/sys/mounts", read},
		{http.MethodGet, plan.names.Namespace + "/" + databaseBindingMount + "/data/order", read},
		{http.MethodPost, plan.names.Namespace + "/" + databaseBindingMount + "/config", read},
		{http.MethodPost, foreign.namespacePath, writer},
		{http.MethodPost, plan.names.Namespace + "/" + databaseBindingMount + "/data/order", writer},
		{http.MethodPost, plan.names.Namespace + "/sys/auth/" + databaseCertMount, writer},
		{http.MethodPost, dbordereffect.DatabaseEnrollmentParentNamespace + "/auth/token/create", writer},
	} {
		err := bao.call(ctx, check.method, check.path, check.token, nil, nil)
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("%s %s escaped the exact enrollment ACL: %v", check.method, check.path, err)
		}
	}
}

func verifyDatabaseKubernetesEnrollmentReportV2(t *testing.T, readback BaoDatabaseEnrollmentVerifiedReadback,
	confirm BaoDatabaseEnrollmentConfirmationSource,
) {
	t.Helper()
	receipt := readback.Receipt
	digest, err := DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil {
		t.Fatal(err)
	}
	const nonce = "b79726fa-5526-4e33-ab53-3e4af84f6192"
	started := time.Now()
	assignment, err := confirm(t.Context(), receipt.Scope, receipt.Generation)
	if err != nil {
		t.Fatal(err)
	}
	request := BaoDatabaseEnrollmentReportRequest{
		Version: DatabaseEnrollmentKubernetesVersion, Nonce: nonce,
		Receipt: receipt, OpenBaoServerSPKISHA256: readback.OpenBaoServerSPKISHA256, Assignment: assignment,
	}
	request.FoundationAudit = databaseFoundationAuditWitness(request, digest, time.Now().UTC(), true)
	reply := BaoDatabaseEnrollmentReportResponse{Request: request, Observation: BaoDatabaseEnrollmentReportObservation{
		ReceiptSHA256: digest, OpenBaoServerSPKISHA256: request.OpenBaoServerSPKISHA256, Assignment: assignment,
	}}
	wire, err := json.Marshal(reply)
	var decoded BaoDatabaseEnrollmentReportResponse
	if err != nil || !DecodeBaoDatabaseEnrollmentReportPacket(wire, &decoded) || !decoded.Valid(request, started, time.Now()) {
		t.Fatal("the V2 report did not corroborate the exact receipt on the wire")
	}
	for _, edit := range []func(*DatabaseEnrollmentReceipt){
		func(r *DatabaseEnrollmentReceipt) { r.Version = 1 },
		func(r *DatabaseEnrollmentReceipt) { r.IssuerSPKI = strings.Repeat("a", 64) },
		func(r *DatabaseEnrollmentReceipt) { r.Identities = []DatabaseEnrollmentIdentity{} },
		func(r *DatabaseEnrollmentReceipt) { r.Kubernetes = nil },
		func(r *DatabaseEnrollmentReceipt) { r.Kubernetes.WriterRole = r.Kubernetes.ReaderRole },
		func(r *DatabaseEnrollmentReceipt) { r.PlanSHA256 = strings.Repeat("a", 64) },
	} {
		bad := request
		manifest := *receipt.Kubernetes
		bad.Receipt.Kubernetes = &manifest
		edit(&bad.Receipt)
		if bad.Valid(time.Now()) {
			t.Fatal("a malformed V2 receipt was accepted")
		}
	}
}
