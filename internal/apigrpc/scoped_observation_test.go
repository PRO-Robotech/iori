// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const scopedTestDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type scopedJournalFixture struct {
	mu           sync.Mutex
	window       walauthority.ObservationWindow
	claim        walauthority.ObservationClaim
	confirmed    bool
	acceptCalls  int
	accepted     bool
	acceptErr    error
	applyOnError bool
}

func (j *scopedJournalFixture) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	return walauthority.ObservationEpoch{}, nil
}

func (j *scopedJournalFixture) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch,
) (walauthority.ObservationWindow, error) {
	j.window = walauthority.ObservationWindow{ObservationOpening: openings[0], ID: uuid.New(),
		Authority: sha256.Sum256([]byte("test journal")), AdmissionRevision: 1, LeaseID: 1}
	return j.window, nil
}

func (j *scopedJournalFixture) Claim(_ context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, _ []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.claim.Step != 0 || window.ID != j.window.ID || window.ScopeDigest != j.window.ScopeDigest {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	j.claim = walauthority.ObservationClaim{Step: step, Nonce: uuid.New(), Binding: binding, ClaimedAt: time.Now().UTC()}
	return j.claim, nil
}

func (j *scopedJournalFixture) Confirm(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.confirmed || window.ID != j.window.ID || claim != j.claim {
		return walauthority.ErrObservationConflict
	}
	j.confirmed = true
	return nil
}

func (j *scopedJournalFixture) AcceptConfirmation(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.acceptCalls++
	// A signed opening recreates the same deadline instant in UTC.
	expected := j.window
	expected.Deadline = expected.Deadline.UTC()
	window.Deadline = window.Deadline.UTC()
	if !j.confirmed || j.accepted || window != expected || claim != j.claim {
		return walauthority.ErrObservationConflict
	}
	if j.acceptErr != nil {
		j.accepted = j.applyOnError
		return j.acceptErr
	}
	j.accepted = true
	return nil
}

func (*scopedJournalFixture) SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [32]byte) error {
	return errors.New("unexpected seal in owner HTTP test")
}

type scopedTargetFixture struct{ target *ioriv1.ControllerTarget }

func (scopedTargetFixture) BoundController() (string, string) { return "controller", "account-a" }

func (f scopedTargetFixture) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return f.target, nil
}

type scopedVerifier struct{ cert *x509.Certificate }

func (v scopedVerifier) VerifyController(_ context.Context, leaf *x509.Certificate, bearer string) (access.Actor, error) {
	if !v.cert.Equal(leaf) || bearer != "effect-current" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: "service_account:controller", ClientID: "effect-client", AccountID: "account-a",
		ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func scopedObservationFixture(t *testing.T, profile ControllerProfile) (ScopedObservationSlot, ObservationClaimRequest) {
	slot, claim, _ := scopedObservationFixtureWithSteps(t, profile)
	return slot, claim
}

func scopedObservationFixtureWithSteps(t *testing.T, profile ControllerProfile, further ...workloadobservation.ObservationStep) (
	ScopedObservationSlot, ObservationClaimRequest, workloadobservation.GuardObservation,
) {
	t.Helper()
	addr := store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001"}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: "spiffe://site.test/effect-receipt"}
	receiptKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	receipt, err := workloadobservation.NewOwnerReceiptVerifier(owner, "receipt-key", receiptKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	steps := append([]workloadobservation.ObservationStep{{Verifier: receipt}}, further...)
	graph, err := workloadobservation.NewObservationGraph("installation-a", "spiffe://site.test/guard", steps)
	if err != nil {
		t.Fatal(err)
	}
	_, targets, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "target-a"}})
	if !ok {
		t.Fatal("invalid test protected inventory")
	}
	journal := &scopedJournalFixture{}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	reader := scopedTargetFixture{target: &ioriv1.ControllerTarget{
		PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 4, Revision: proto.Int64(7),
			Address: &ioriv1.EnvironmentAddress{AccountId: addr.AccountID, ProjectId: addr.ProjectID,
				ApplicationId: addr.ApplicationID, EnvironmentId: addr.EnvironmentID}},
		Current:          &ioriv1.SpecSnapshot{Revision: 7, NormalizationVersion: 1, SpecDigest: scopedTestDigest},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: "target-a"}}, ProtectedTargetsDigest: targets,
	}}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key:       workloadfence.Key{InstallationID: "installation-a", OwnerID: "effect-a", TargetID: "target-a", Address: addr},
		ClusterID: "cluster-a", ComponentID: "component-a", ControllerID: "controller", Endpoint: endpoint,
		Slots: 1, Targets: reader, Journal: journal, Graph: graph,
		Selectors: func(workloadobservation.ObservationTarget, workloadobservation.GuardReadScope) ([]string, error) {
			selectors := make([]string, len(steps))
			for i := range selectors {
				selectors[i] = scopedTestDigest
			}
			return selectors, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Truncate(time.Millisecond)
	request := workloadgrant.Request{AttemptID: uuid.NewString(), StartedAt: start, Deadline: start.Add(3 * time.Second),
		Endpoint: endpoint, Reference: workloaddelivery.Reference{Path: "config/data/setting", Version: "1"}, Keys: []string{"feature"},
		Approval: workloadgrant.Approval{FenceTargetID: "target-a", Scope: workloaddelivery.Scope{
			InstallationID: "installation-a", ClusterID: "cluster-a", AccountID: addr.AccountID, ProjectID: addr.ProjectID,
			ApplicationID: addr.ApplicationID, EnvironmentID: addr.EnvironmentID, ComponentID: "component-a",
			NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(), ProfileID: "profile-a",
			ProfileDigest: scopedTestDigest, LaunchPlanDigest: scopedTestDigest, AssignmentGeneration: "4", Revision: "7",
		}},
	}
	observation, err := coordinator.Begin(t.Context(), request, scopedTestDigest)
	if err != nil {
		t.Fatal(err)
	}
	config := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/iori-owner", KeyID: "opening-key",
		Authority: journal.window.Authority, Scope: workloadobservation.ObservationOpeningScopePin{
			Address: addr, ClusterID: "cluster-a", ControllerID: "controller", WorkloadTargetID: "target-a", ComponentID: "component-a",
		},
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{40}, ed25519.SeedSize))
	signer, err := workloadobservation.NewObservationOpeningSigner(config, key)
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(config, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signer.Sign(time.Now(), observation, 1)
	if err != nil {
		t.Fatal(err)
	}
	slot := ScopedObservationSlot{ID: "effect-slot", Profile: profile, Owner: owner, Openings: openings, Signer: signer, Journal: journal}
	return slot, ObservationClaimRequest{Slot: slot.ID, Opening: compact, Step: 1, Selector: scopedTestDigest}, observation
}

func TestScopedObservationOverPrivateMTLS(t *testing.T) {
	ca := issueCertificate(t, 1, nil, 0)
	serverPeer, _ := url.Parse("spiffe://site.test/iori-observation")
	serverCert := issueCertificate(t, 2, &ca, x509.ExtKeyUsageServerAuth, serverPeer)
	peer, _ := url.Parse("spiffe://site.test/effect-authority")
	foreign, _ := url.Parse("spiffe://site.test/uninstalled")
	clientCert := issueCertificate(t, 3, &ca, x509.ExtKeyUsageClientAuth, peer)
	foreignCert := issueCertificate(t, 4, &ca, x509.ExtKeyUsageClientAuth, foreign)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	profile := ControllerProfile{PeerURI: peer.String(), SubjectID: "service_account:controller",
		ClientID: "effect-client", AccountID: "account-a"}
	slot, claim := scopedObservationFixture(t, profile)
	deniedSlot, deniedClaim := scopedObservationFixture(t, profile)
	deniedSlot.ID, deniedClaim.Slot = "denied-slot", "denied-slot"
	journal := slot.Journal.(*scopedJournalFixture)
	verifier := scopedVerifier{cert: clientCert.Leaf}
	var checks atomic.Int32
	var authorizerDenied atomic.Bool
	authorize := func(_ context.Context, target workloadobservation.ObservationTarget) error {
		if target.ControllerID != "controller" || target.Scope.SpecRevision != 7 || target.WorkloadTargetID != "target-a" {
			t.Error("scope changed before the live target check")
			return status.Error(codes.Internal, "wrong scope")
		}
		checks.Add(1)
		if authorizerDenied.Load() {
			return status.Error(codes.PermissionDenied, "backend diagnostic must not reach the owner")
		}
		journal.mu.Lock()
		defer journal.mu.Unlock()
		if journal.claim.Step != 1 || !journal.confirmed {
			t.Error("live target check ran before its one-use journal entry")
		}
		return nil
	}
	duplicate := slot
	duplicate.Profile.PeerURI = foreign.String()
	duplicate.Profile.ClientID = "other-effect-client"
	if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot, duplicate}); err == nil {
		t.Fatal("a second admission profile could redeem the receipt owner's reservation")
	}
	handler, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot, deniedSlot})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewObservedWithScopedObservation(serverCert, roots, verifier, testController{}, testOperations{}, nil, nil, handler)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	origin := "https://" + listener.Addr().String()
	makeClient := func(cert tls.Certificate) *http.Client {
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		transport := &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		}}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 2 * time.Second}
	}
	owner, alien := makeClient(clientCert), makeClient(foreignCert)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	liveClient, err := NewObservationOwnerClient(ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: "https://" + net.JoinHostPort("localhost", port), PeerURI: serverPeer.String(),
			RootCAs: roots, ClientCertificate: clientCert, Timeout: 2 * time.Second},
		Slot: slot.ID, Credential: func(context.Context) (string, error) { return "effect-current", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(c *http.Client, path string, payload any, credential string, want int) []byte {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("X-Subject-Id", "service_account:forged")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		reply, err := io.ReadAll(resp.Body)
		if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != want || resp.Header.Get("X-Request-Id") == "" ||
			strings.Contains(string(reply), "backend diagnostic") {
			t.Fatalf("owner response: status %d, proto %s, body %s, error %v, want %d", resp.StatusCode, resp.Proto, reply, err, want)
		}
		return reply
	}
	post(alien, ObservationClaimPath, claim, "effect-current", http.StatusUnauthorized)
	post(owner, ObservationClaimPath, claim, "revoked", http.StatusUnauthorized)
	wrong := claim
	wrong.Step++
	post(owner, ObservationClaimPath, wrong, "effect-current", http.StatusForbidden)
	if checks.Load() != 0 {
		t.Fatal("invalid owner reached live target")
	}
	signed, err := liveClient.Claim(t.Context(), claim.Opening, claim.Step, claim.Selector, nil)
	if err != nil {
		t.Fatalf("admitted h2 owner claim: %v", err)
	}
	if checks.Load() != 0 {
		t.Fatal("claim performed the live target check before physical I/O")
	}
	now := time.Now()
	verified, err := slot.Openings.Verify(now, claim.Opening, slot.Owner, claim.Step, claim.Selector)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slot.Openings.VerifyReservation(now, signed, verified); err != nil {
		t.Fatal(err)
	}
	confirm := ObservationConfirmRequest{Slot: claim.Slot, Opening: claim.Opening,
		Step: claim.Step, Selector: claim.Selector, Reservation: signed}
	forged := confirm
	forged.Reservation = claim.Opening
	post(owner, ObservationConfirmPath, forged, "effect-current", http.StatusForbidden)
	post(owner, ObservationConfirmPath, confirm, "revoked", http.StatusUnauthorized)
	if err := liveClient.Confirm(t.Context(), claim.Opening, signed, claim.Step, claim.Selector); err != nil {
		t.Fatalf("admitted h2 owner late confirmation: %v", err)
	}
	post(owner, ObservationConfirmPath, confirm, "effect-current", http.StatusServiceUnavailable)
	post(owner, ObservationClaimPath, claim, "effect-current", http.StatusServiceUnavailable)
	if checks.Load() != 1 {
		t.Fatal("retry reached live target without a new successful CAS")
	}
	authorizerDenied.Store(true)
	body := post(owner, ObservationClaimPath, deniedClaim, "effect-current", http.StatusOK)
	var deniedReply ObservationClaimReply
	if !decodeObservationPacket(body, &deniedReply) {
		t.Fatal("claim did not return a reservation for the late permission check")
	}
	deniedConfirm := ObservationConfirmRequest{Slot: deniedClaim.Slot, Opening: deniedClaim.Opening,
		Step: deniedClaim.Step, Selector: deniedClaim.Selector, Reservation: deniedReply.Reservation}
	body = post(owner, ObservationConfirmPath, deniedConfirm, "effect-current", http.StatusForbidden)
	if bytes.Contains(body, []byte("reservation")) {
		t.Fatal("denied live target returned a signed reservation")
	}
	post(owner, ObservationConfirmPath, deniedConfirm, "effect-current", http.StatusServiceUnavailable)
	if checks.Load() != 2 {
		t.Fatal("a denied live check could repeat its consumed CAS")
	}
}

func TestSignedEffectAcceptanceFollowsLiveAuthorizationAndCurrentProfile(t *testing.T) {
	ca := issueCertificate(t, 30, nil, 0)
	peer, _ := url.Parse("spiffe://site.test/effect-authority")
	cert := issueCertificate(t, 31, &ca, x509.ExtKeyUsageClientAuth, peer)
	profile := ControllerProfile{PeerURI: peer.String(), SubjectID: "service_account:controller",
		ClientID: "effect-client", AccountID: "account-a"}
	guardProfile := profile
	guardProfile.PeerURI, guardProfile.ClientID = "spiffe://site.test/guard", "guard-client"
	guard := &ScopedGuardSlot{
		Profile: guardProfile,
		Begin: func(context.Context, string) (workloadobservation.GuardOpenings, error) {
			return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
		},
		Seal: func(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error) {
			return false, nil
		},
	}
	for _, tc := range []struct {
		name          string
		legacy        bool
		authorization error
		profileError  error
		writeError    error
		cancelDuring  bool
		wantStatus    int
		wantProfile   bool
		wantAccept    bool
		wantPersist   bool
	}{
		{name: "signed accepted", wantStatus: http.StatusNoContent, wantProfile: true, wantAccept: true, wantPersist: true},
		{name: "legacy confirmation keeps original journal semantics", legacy: true, wantStatus: http.StatusNoContent},
		{name: "late IAM denial", authorization: status.Error(codes.PermissionDenied, "internal IAM detail"), wantStatus: http.StatusForbidden},
		{name: "late IAM uncertainty", authorization: status.Error(codes.Unavailable, "internal IAM detail"), wantStatus: http.StatusServiceUnavailable},
		{name: "profile removed after IAM", profileError: access.ErrUnauthenticated, wantStatus: http.StatusForbidden, wantProfile: true},
		{name: "profile unavailable", profileError: access.ErrUnavailable, wantStatus: http.StatusServiceUnavailable, wantProfile: true},
		{name: "uncertain reply after acceptance write", writeError: errors.New("internal acceptance detail"), wantStatus: http.StatusServiceUnavailable, wantProfile: true, wantAccept: true, wantPersist: true},
		{name: "attempt canceled during IAM", cancelDuring: true, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot, claim := scopedObservationFixture(t, profile)
			journal := slot.Journal.(*scopedJournalFixture)
			journal.acceptErr = tc.writeError
			journal.applyOnError = tc.wantPersist
			if !tc.legacy {
				slot.Guard = guard
			}
			var checkedIAM, checkedProfile bool
			verifier := scopedEffectAcceptanceVerifier{scopedVerifier: scopedVerifier{cert: cert.Leaf},
				check: func(_ context.Context, leaf *x509.Certificate, expected ControllerProfile) error {
					if !checkedIAM || journal.acceptCalls != 0 || !leaf.Equal(cert.Leaf) || expected != profile {
						t.Fatal("profile recheck did not follow IAM for the original admitted peer")
					}
					checkedProfile = true
					return tc.profileError
				}}
			confirmContext, cancel := context.WithCancel(t.Context())
			defer cancel()
			authorize := func(context.Context, workloadobservation.ObservationTarget) error {
				if !journal.confirmed || journal.acceptCalls != 0 || checkedProfile {
					t.Fatal("IAM did not run between reservation and profile/acceptance")
				}
				checkedIAM = true
				if tc.cancelDuring {
					cancel()
				}
				return tc.authorization
			}
			handler, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot})
			if err != nil {
				t.Fatal(err)
			}
			post := func(ctx context.Context, path string, packet any) *httptest.ResponseRecorder {
				t.Helper()
				payload, err := json.Marshal(packet)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(payload))
				r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert.Leaf},
					VerifiedChains: [][]*x509.Certificate{{cert.Leaf, ca.Leaf}}}
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Authorization", "Bearer effect-current")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, r)
				return response
			}
			opened := post(t.Context(), ObservationClaimPath, claim)
			var reserved ObservationClaimReply
			if opened.Code != http.StatusOK || !decodeObservationPacket(opened.Body.Bytes(), &reserved) {
				t.Fatalf("initial claim failed: status %d", opened.Code)
			}
			confirmation := ObservationConfirmRequest{Slot: claim.Slot, Opening: claim.Opening, Step: claim.Step,
				Selector: claim.Selector, Reservation: reserved.Reservation}
			response := post(confirmContext, ObservationConfirmPath, confirmation)
			wantWrites := 0
			if tc.wantAccept {
				wantWrites = 1
			}
			if response.Code != tc.wantStatus || strings.Contains(response.Body.String(), "internal") ||
				checkedProfile != tc.wantProfile || journal.acceptCalls != wantWrites || journal.accepted != tc.wantPersist {
				t.Fatalf("status %d, profile rechecked %t, acceptance calls %d, durable acceptance %t",
					response.Code, checkedProfile, journal.acceptCalls, journal.accepted)
			}
			if replay := post(t.Context(), ObservationConfirmPath, confirmation); replay.Code != http.StatusServiceUnavailable || journal.acceptCalls != wantWrites {
				t.Fatal("a consumed confirmation retried its acceptance")
			}
		})
	}

	slot, _ := scopedObservationFixture(t, profile)
	slot.Journal = struct{ ScopedObservationJournal }{slot.Journal}
	slot.Guard = guard
	verifier := scopedEffectAcceptanceVerifier{scopedVerifier: scopedVerifier{cert: cert.Leaf}}
	authorize := func(context.Context, workloadobservation.ObservationTarget) error { return nil }
	if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot}); err == nil {
		t.Fatal("signed slot accepted a journal without durable acceptance")
	}
	slot.Guard = nil
	if _, err := NewScopedObservationHandler(verifier.scopedVerifier, authorize, []ScopedObservationSlot{slot}); err != nil {
		t.Fatalf("legacy slot now requires signed acceptance support: %v", err)
	}
}

type scopedEffectAcceptanceVerifier struct {
	scopedVerifier
	check func(context.Context, *x509.Certificate, ControllerProfile) error
}

func (v scopedEffectAcceptanceVerifier) verifyScopedObservationProfile(ctx context.Context, cert *x509.Certificate, profile ControllerProfile) error {
	return v.check(ctx, cert, profile)
}
