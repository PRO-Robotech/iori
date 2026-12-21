//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentDatabaseOpenBaoV2GrantFencesAcceptedAndPublishedOrders(t *testing.T) {
	report := newKubernetesReportFixture(t)
	report.reportCurrent()
	receipt := report.readback.Receipt
	binding := report.owner.session.Binding
	sessions := report.owner.workload.databaseWriterSessions
	sessions.enrollments = report.owner.workload.databaseEnrollments
	// This path consumes a writer publication. It never probes the physical provider.
	profile := dborderbridge.NativeDatabaseProviderProfileSession{
		Scope: receipt.Scope, TargetID: sessions.enrollments.targetID, ComponentID: "database-client",
		ClusterID: "cluster", ProviderNamespaceUID: uuid.NewString(), VaultAudience: "writer",
		Vault: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: receipt.Namespace, KVMount: receipt.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		ReadTarget: func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
			t.Error("publication consumer probed the provider target")
			return nil, dborderowner.ErrDenied
		},
		ConfirmWriter: func(context.Context, dborderowner.Scope) error {
			t.Error("publication consumer probed the writer")
			return dborderowner.ErrDenied
		},
		ReadProvider: func(context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
			t.Error("publication consumer probed the physical provider")
			return dborderbridge.NativeDatabaseProviderObservation{}, dborderowner.ErrDenied
		},
	}
	transport := fixtureCentralPublicationReader(t, sessions, receipt.Generation)

	pin := databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor}
	publication := dborderbridge.NativePublicationObservation{
		Publication: testWriterPublication(profile, pin), DecisionID: uuid.NewString(), AssignmentID: profile.TargetID,
	}
	publication.AssignmentGeneration, publication.AssignmentRevision = binding.Generation, binding.Revision
	publication.WorkloadServiceAccountID, publication.WorkloadClientID = binding.ServiceAccountID, binding.ClientID
	publication.WALGeneration, publication.ServerSPKISHA256 = report.owner.session.Approval.Generation, report.readback.OpenBaoServerSPKISHA256
	order := dborderowner.EffectOrder{Key: publication.Publication.Key, AttemptID: publication.Publication.AttemptID, DecisionID: publication.DecisionID}
	digest := "sha256:" + strings.Repeat("a", 64)
	accepted := dborderowner.AcceptedOrder{Admission: dborderowner.Admission{
		Key: order.Key, AttemptID: order.AttemptID, DecisionID: order.DecisionID, Class: spec.DatabaseClassPostgresSmall,
		AssignmentGeneration: binding.Generation, SpecRevision: binding.Revision, ControllerSubjectID: "service_account:controller",
		SpecDigest: digest, ProtectedTargetsDigest: digest,
	}, AcceptedAt: time.Now().Add(-time.Minute).UTC(), EvidenceDigest: digest}
	initial := dborderbridge.NativeInitialBindingObservation{Accepted: accepted, Binding: publication.Publication.Binding,
		Vault: profile.Vault, ServerSPKISHA256: publication.ServerSPKISHA256, Enrollment: pin, AssignmentID: profile.TargetID,
		AssignmentGeneration: binding.Generation, AssignmentRevision: binding.Revision, WorkloadServiceAccountID: binding.ServiceAccountID,
		WorkloadClientID: binding.ClientID, WALGeneration: publication.WALGeneration}
	var published atomic.Bool
	session, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	release, err := sessions.registerOwner(session, profile,
		func(ctx context.Context, key dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if !published.Load() || key != order.Key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrUnavailable
			}
			now := time.Now().UTC()
			result := publication
			result.ObservedAt, result.ValidUntil = now, now.Add(dborderowner.DatabaseProviderProbeLifetime)
			return result, ctx.Err()
		},
		func(ctx context.Context, key dborderowner.Key) (dborderbridge.NativeInitialBindingObservation, error) {
			if published.Load() || key != order.Key {
				return dborderbridge.NativeInitialBindingObservation{}, dborderowner.ErrUnavailable
			}
			now := time.Now().UTC()
			result := initial
			result.ObservedAt, result.ValidUntil = now, now.Add(dborderowner.DatabaseProviderProbeLifetime)
			return result, ctx.Err()
		},
		nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	currentWriter, err := sessions.lookup(t.Context(), order.Key.Scope)
	if err != nil {
		t.Fatal(err)
	}
	target := kindidentity.DatabaseCurrentBindingTarget{Order: order, Vault: initial.Vault, Binding: initial.Binding, Enrollment: pin,
		ServerSPKI: initial.ServerSPKISHA256}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	const purpose = kindidentity.DatabaseCurrentBindingValues
	actorUID := uuid.NewString()
	authority := assignmentOpenBaoV2Authority{server: target.ServerSPKI, installation: target.Order.Key.Scope.InstallationID, grant: private,
		directory: transport, verify: func(_ context.Context, got kindidentity.DatabaseCurrentBindingTarget,
			use kindidentity.DatabaseCurrentBindingPurpose, assignment kindidentity.DatabaseEnrollmentConfirmation,
		) error {
			if got != target || use != purpose || assignment.WALGeneration != publication.WALGeneration {
				return dborderowner.ErrDenied
			}
			return nil
		}}
	request := func() assignmentOpenBaoV2GrantRequest {
		return assignmentOpenBaoV2GrantRequest{ID: uuid.NewString(), ObservationID: uuid.NewString(), ActorUID: actorUID, Receipt: receipt, Target: target,
			Purpose: purpose, Probe: dbordereffect.OpenBaoVersionOne}
	}
	check := func() assignmentOpenBaoV2Grant {
		t.Helper()
		grant, err := authority.authorize(t.Context(), request(), currentWriter.publicationID)
		if err != nil || !grant.Verify(public, time.Now()) {
			t.Fatalf("live accepted order did not authorize current read: published=%t err=%v", published.Load(), err)
		}
		if until, err := authority.revalidate(t.Context(), grant); err != nil || !time.Now().Before(until) || until.After(grant.ExpiresAt) {
			t.Fatalf("the current read could not be revalidated: %v", err)
		}
		return grant
	}
	before := check()
	// The same provider checks drive the central pull contract. Only the
	// signed request result crosses the directory and its deadline stays exact.
	readControl := func(req kindidentity.DatabaseBindingControlRequest) *kindidentity.DatabaseBindingControlResult {
		t.Helper()
		ports := &AssignmentDatabaseOpenBaoV2Ports{public: public, sessions: sessions}
		sessions.bindingControl = func(ctx context.Context, req kindidentity.DatabaseBindingControlRequest) (*kindidentity.DatabaseBindingControlResult, error) {
			result, err := authority.bindingControlResult(ctx, req)
			return &result, err
		}
		result, err := ports.readControl(t.Context(), req)
		if err != nil {
			t.Fatalf("signed binding control result was unavailable: %v", err)
		}
		return result.DatabaseBindingControlResult
	}
	grantRequest := request()
	authorized := readControl(kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingAuthorize,
		Nonce: grantRequest.ID, Key: order.Key, Generation: pin.Generation, Authorize: &grantRequest})
	if authorized.Grant == nil || authorized.Grant.WriterSessionID != before.WriterSessionID ||
		!authorized.Grant.Verify(public, time.Now()) {
		t.Fatal("central authorization was not scoped to the current writer")
	}
	proof := readControl(kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingRevalidate,
		Nonce: uuid.NewString(), Key: order.Key, Generation: pin.Generation, Revalidate: authorized.Grant})
	if !proof.Revalidated || proof.ValidUntil.After(authorized.Grant.ExpiresAt) {
		t.Fatal("central revalidation extended the initial authorization")
	}
	initialRead, err := kindidentity.NewBaoDatabaseInitialBindingClient(receipt, transport, target.ServerSPKI,
		target.Vault.Origin, target.Vault.KVMount+"/data/orders")
	if err != nil {
		t.Fatal(err)
	}
	if first, err := initialRead(t.Context(), order.Key); err != nil || first.Enrollment.Order != accepted || first.WriterSessionID != before.WriterSessionID {
		t.Fatalf("the platform did not recover the exact pre-CAS observation: %v", err)
	}
	published.Store(true)
	after := check()
	publicationRead, err := kindidentity.NewBaoDatabasePublicationConfirmationClient(order.Key.Scope, transport)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := publicationRead(t.Context(), order.Key); err != nil || got.Publication != publication.Publication || got.Assignment.WriterSessionID != after.WriterSessionID {
		t.Fatalf("the platform did not recover the exact publication: %v", err)
	}
	if before.WriterSessionID != after.WriterSessionID || before.AssignmentSHA256 != after.AssignmentSHA256 {
		t.Fatal("publication changed the authorization for the same confirmed binding")
	}
	for _, change := range []func(*kindidentity.DatabaseCurrentBindingTarget){
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Order.DecisionID = uuid.NewString() },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Order.AttemptID = uuid.NewString() },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.ServerSPKI[0] ^= 1 },
		func(v *kindidentity.DatabaseCurrentBindingTarget) { v.Enrollment.NamespaceID = "elsewhere" },
	} {
		substituted := request()
		change(&substituted.Target)
		if got, err := authority.authorize(t.Context(), substituted, currentWriter.publicationID); err == nil || len(got.Proof) != 0 {
			t.Fatal("the authority signed a substituted current binding target")
		}
	}
	logins := 0
	consumer := newAssignmentOpenBaoV2GrantConsumer(purpose, authority.installation, authority.server, public,
		func(_ context.Context, got kindidentity.DatabaseCurrentBindingTarget, uid string, until time.Time) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			logins++
			if got != target || uid != actorUID {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoBindingNativeRequestCredential{Token: "fixture", ExpiresAt: until}, nil
		})
	substituted := after
	substituted.Request.ActorUID = uuid.NewString()
	if _, err := consumer.credential(t.Context(), substituted); !errors.Is(err, dborderowner.ErrDenied) || logins != 0 {
		t.Fatalf("a substituted actor reached the native login: %v", err)
	}
	if _, err := consumer.credential(t.Context(), after); err != nil {
		t.Fatal(err)
	}
	if _, err := consumer.credential(t.Context(), after); !errors.Is(err, dborderowner.ErrDenied) || logins != 1 {
		t.Fatalf("an authority reused a grant: %v", err)
	}
	direct := check()
	leaf := transport.ClientCertificate.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(transport.ClientCertificate.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(direct)
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, assignmentOpenBaoV2CredentialPath, bytes.NewReader(raw))
	post.Header.Set("Content-Type", "application/json")
	post.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	response := httptest.NewRecorder()
	assignmentOpenBaoV2AuthorityHandler(leaf.URIs[0].String(), sha256.Sum256(leaf.RawSubjectPublicKeyInfo), consumer).ServeHTTP(response, post)
	var projected dbordereffect.OpenBaoBindingNativeRequestCredential
	if response.Code != http.StatusOK || !decodeDatabaseOwnerPacket(response.Body.Bytes(), &projected) ||
		!projected.ExpiresAt.Equal(direct.ExpiresAt) {
		t.Fatalf("the credential route rejected the signed RFC3339 grant: HTTP %d", response.Code)
	}
	if got, err := authority.authorize(t.Context(), request(), uuid.NewString()); err == nil || len(got.Proof) != 0 {
		t.Fatal("request presented by a different writer session was granted")
	}

	started, finished := make(chan struct{}), make(chan error, 1)
	sessions.bindingControl = func(ctx context.Context, _ kindidentity.DatabaseBindingControlRequest) (*kindidentity.DatabaseBindingControlResult, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	go func() {
		ports := &AssignmentDatabaseOpenBaoV2Ports{public: public, sessions: sessions}
		pending := request()
		_, err := ports.readControl(t.Context(), kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingAuthorize,
			Nonce: pending.ID, Key: order.Key, Generation: pin.Generation, Authorize: &pending})
		finished <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("the request did not reach the directory")
	}
	released := make(chan struct{})
	go func() {
		release()
		close(released)
	}()
	select {
	case <-released:
		if err := <-finished; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("a cancelled writer retained authority: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the directory wait held the common writer lock")
	}
	if _, err := authority.revalidate(t.Context(), after); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("the previous writer still authorized the credential: %v", err)
	}
}

func fixtureCentralPublicationReader(t *testing.T, sessions *activeDatabaseWriterSessions, generation string) ownerhttp.Config {
	t.Helper()
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	certificate := func(name, uri string, usage x509.ExtKeyUsage, serial int64) tls.Certificate {
		t.Helper()
		files := effectTestCertificate(t, dir, caFile, caKey, name, uri, usage, serial)
		leaf, err := tls.LoadX509KeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	serverCert := certificate("api", kindidentity.DatabaseEnrollmentDirectoryServerURI, x509.ExtKeyUsageServerAuth, 71)
	platform := certificate("platform", kindidentity.DatabaseEnrollmentDirectoryClientURI, x509.ExtKeyUsageClientAuth, 72)
	roots, err := LoadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: roots,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], kindidentity.DatabaseEnrollmentDirectoryClientURI) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, kindidentity.DatabasePublicationReadLimit))
		var request kindidentity.DatabasePublicationReadRequest
		if err != nil || !kindidentity.DecodeDatabasePublicationReadPacket(raw, &request) || !request.Valid(time.Now()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		expected := map[string]string{"current": kindidentity.DatabasePublicationCurrentPath, "initial": kindidentity.BaoDatabaseInitialBindingPath,
			"publication": dborderbridge.NativePublicationConfirmationPath}[request.Kind]
		if r.RequestURI != expected {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ctx, stop := context.WithDeadline(r.Context(), request.Deadline)
		defer stop()
		entry, err := sessions.lookup(ctx, request.Key.Scope)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		result, err := readActiveDatabaseWriter(ctx, sessions, entry, func(read context.Context) (kindidentity.DatabasePublicationReadResult, error) {
			fact, err := sessions.enrollments.reports.Read(read, request.Key.Scope, generation)
			if err != nil {
				return kindidentity.DatabasePublicationReadResult{}, err
			}
			return sessions.observePublicationRead(read, entry, kindidentity.DatabasePublicationReadClaim{Request: request, Assignment: fact.Assignment}), nil
		})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body := directoryWireJSON(t, kindidentity.DatabasePublicationReadResponse{Request: request, Result: &result})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	endpoint := assignmentAdmissionProviderTestServe(t, server)
	return ownerhttp.Config{Origin: endpoint.URL, PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI,
		PeerSPKISHA256: sha256.Sum256(serverCert.Leaf.RawSubjectPublicKeyInfo), ClientCertificate: platform, RootCAs: roots}
}
