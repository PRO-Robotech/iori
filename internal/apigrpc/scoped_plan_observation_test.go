// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const planFixtureOwner = "spiffe://site.test/plan-receipt"

type planClaimJournal struct {
	*scopedJournalFixture
	plan      walauthority.ObservationClaim
	planCalls atomic.Int32
}

func (j *planClaimJournal) ClaimAfterAcceptance(_ context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.planCalls.Add(1)
	if step != 2 || j.plan.Step != 0 || !j.accepted || window.ID != j.window.ID ||
		window.ScopeDigest != j.window.ScopeDigest || len(predecessors) != 1 || predecessors[0] != j.claim {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	j.plan = walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}
	return j.plan, nil
}

func planClaimFixture(t *testing.T, effect ControllerProfile, planURI string, pin [32]byte) (
	ScopedObservationSlot, ObservationClaimRequest, ObservationClaimRequest, *planClaimJournal, ed25519.PrivateKey,
) {
	t.Helper()
	planKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{19}, ed25519.SeedSize))
	planOwner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: planFixtureOwner}
	planVerifier, err := workloadobservation.NewOwnerReceiptVerifier(planOwner, "plan-key", planKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	slot, effectClaim, observation := scopedObservationFixtureWithSteps(t, effect,
		workloadobservation.ObservationStep{Verifier: planVerifier, Predecessors: []uint16{1}})
	journal := &planClaimJournal{scopedJournalFixture: slot.Journal.(*scopedJournalFixture)}
	slot.Journal = journal
	guard := effect
	guard.PeerURI, guard.ClientID = "spiffe://site.test/guard", "guard-client"
	slot.Guard = &ScopedGuardSlot{
		Profile: guard,
		Begin: func(context.Context, string) (workloadobservation.GuardOpenings, error) {
			return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
		},
		Seal: func(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error) {
			return false, nil
		},
	}
	slot.Plan = &ScopedMetadataSlot{PeerURI: planURI, OwnerURI: planOwner.Identity, PeerKeySHA256: pin}
	opening, err := slot.Openings.Verify(time.Now(), effectClaim.Opening, slot.Owner, 1, effectClaim.Selector)
	if err != nil {
		t.Fatal(err)
	}
	reserved, signed, err := slot.Signer.ClaimAndSign(t.Context(), journal, time.Now(), opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := slot.Openings.ConfirmReservation(t.Context(), journal, time.Now(), signed, opening); err != nil {
		t.Fatal(err)
	}
	effectKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	signer, err := workloadobservation.NewOwnerReceiptSigner(slot.Owner, "receipt-key", effectKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	receipt, err := signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, ResultDigest: scopedTestDigest, MeasuredAt: now})
	if err != nil {
		t.Fatal(err)
	}
	planOpening, err := slot.Signer.Sign(time.Now(), observation, 2)
	if err != nil {
		t.Fatal(err)
	}
	plan := ObservationClaimRequest{Slot: slot.ID, Opening: planOpening, Step: 2, Selector: scopedTestDigest,
		Predecessors: []workloadobservation.ObservationOutcome{{Claim: reserved.Claim, ResultDigest: scopedTestDigest, MeasuredAt: now, Receipt: receipt}}}
	return slot, plan, effectClaim, journal, planKey
}

func TestScopedPlanClaimUsesOnlyItsPinnedMTLSAndSignedPredecessor(t *testing.T) {
	ca := issueCertificate(t, 50, nil, 0)
	apiURI, _ := url.Parse("spiffe://site.test/observation-api")
	planURI, _ := url.Parse("spiffe://site.test/plan-authority")
	profileURI, _ := url.Parse("spiffe://site.test/profile-authority")
	effectURI, _ := url.Parse("spiffe://site.test/effect-authority")
	guardURI, _ := url.Parse("spiffe://site.test/guard")
	api := issueCertificate(t, 51, &ca, x509.ExtKeyUsageServerAuth, apiURI)
	plan := issueCertificate(t, 52, &ca, x509.ExtKeyUsageClientAuth, planURI)
	wrongPlanKey := issueCertificate(t, 53, &ca, x509.ExtKeyUsageClientAuth, planURI)
	effect := issueCertificate(t, 54, &ca, x509.ExtKeyUsageClientAuth, effectURI)
	guard := issueCertificate(t, 55, &ca, x509.ExtKeyUsageClientAuth, guardURI)
	effectAlias := issuePlanPeerWithKey(t, ca, 56, effectURI, plan.PrivateKey.(crypto.Signer))
	guardAlias := issuePlanPeerWithKey(t, ca, 57, guardURI, plan.PrivateKey.(crypto.Signer))
	profile := issueCertificate(t, 59, &ca, x509.ExtKeyUsageClientAuth, profileURI)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	effectProfile := ControllerProfile{PeerURI: effectURI.String(), SubjectID: "service_account:controller",
		ClientID: "effect-client", AccountID: "account-a"}
	slot, claim, effectClaim, journal, planReceiptKey := planClaimFixture(t, effectProfile, planURI.String(),
		sha256.Sum256(plan.Leaf.RawSubjectPublicKeyInfo))
	var iamCalls atomic.Int32
	verifier := scopedGuardWireVerifier(func(context.Context, *x509.Certificate, string) (access.Actor, error) {
		iamCalls.Add(1)
		return access.Actor{}, access.ErrUnauthenticated
	})
	authorize := func(context.Context, workloadobservation.ObservationTarget) error {
		iamCalls.Add(1)
		return access.ErrUnavailable
	}
	for _, tc := range []struct {
		name string
		edit func(*ScopedObservationSlot)
	}{
		{"no Guard lifecycle", func(s *ScopedObservationSlot) { s.Guard = nil }},
		{"empty pin", func(s *ScopedObservationSlot) { s.Plan.PeerKeySHA256 = [32]byte{} }},
		{"no acceptance-aware Claim", func(s *ScopedObservationSlot) { s.Journal = journal.scopedJournalFixture }},
		{"Effect SAN", func(s *ScopedObservationSlot) { s.Plan.PeerURI = effectURI.String() }},
		{"Guard SAN", func(s *ScopedObservationSlot) { s.Plan.PeerURI = guardURI.String() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, identity := slot, *slot.Plan
			changed.Plan = &identity
			tc.edit(&changed)
			if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{changed}); err == nil {
				t.Fatal("invalid Plan enrollment was accepted")
			}
		})
	}
	alias, identity := slot, *slot.Plan
	alias.ID, identity.PeerURI = "alias-slot", "spiffe://site.test/second-plan-peer"
	identity.OwnerURI = "spiffe://site.test/second-plan-receipt"
	alias.Plan = &identity
	if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot, alias}); err == nil ||
		!strings.Contains(err.Error(), "distinct TLS keys") {
		t.Fatalf("shared SPKI across Plan peer URIs not rejected: %v", err)
	}
	identity.PeerURI = slot.Plan.PeerURI
	if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot, alias}); err != nil {
		t.Fatalf("same role-only mTLS credential could not serve a second enrolled slot: %v", err)
	}
	profileClaim := ScopedMetadataSlot{PeerURI: profileURI.String(), OwnerURI: "spiffe://site.test/profile-receipt",
		PeerKeySHA256: sha256.Sum256(profile.Leaf.RawSubjectPublicKeyInfo)}
	crossRole := slot
	wrongProfileKey := profileClaim
	wrongProfileKey.PeerKeySHA256 = slot.Plan.PeerKeySHA256
	crossRole.ProfileClaim = &wrongProfileKey
	if _, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{crossRole}); err == nil {
		t.Fatal("Profile reused the Plan TLS key")
	}
	slot.ProfileClaim = &profileClaim
	handler, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{slot})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewObservedWithScopedObservation(api, roots, verifier, testController{}, testOperations{}, nil, nil, handler)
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
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + net.JoinHostPort("localhost", port)
	post := func(cert tls.Certificate, path string, packet any, bearer string, want int) {
		t.Helper()
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		transport := &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{RootCAs: roots,
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
		defer transport.CloseIdleConnections()
		raw, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := (&http.Client{Transport: transport, Timeout: 2 * time.Second}).Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.ProtoMajor != 2 || response.StatusCode != want ||
			bytes.Contains(body, []byte("reservation")) || bytes.Contains(body, []byte("submitted-bearer")) {
			t.Fatalf("%s returned status %d or leaked material, want %d: %v", path, response.StatusCode, want, err)
		}
	}
	post(effect, ObservationPlanClaimPath, nil, "", http.StatusUnauthorized)
	post(guard, ObservationPlanClaimPath, nil, "", http.StatusUnauthorized)
	post(wrongPlanKey, ObservationPlanClaimPath, nil, "", http.StatusUnauthorized)
	post(profile, ObservationPlanClaimPath, claim, "", http.StatusUnauthorized)
	post(plan, ObservationProfileClaimPath, claim, "", http.StatusUnauthorized)
	post(profile, ObservationProfileClaimPath, claim, "submitted-bearer", http.StatusUnauthorized)
	post(profile, ObservationProfileClaimPath, claim, "", http.StatusForbidden)
	post(plan, ObservationPlanClaimPath, claim, "submitted-bearer", http.StatusUnauthorized)
	post(plan, ObservationClaimPath, effectClaim, "submitted-bearer", http.StatusUnauthorized)
	post(effectAlias, ObservationConfirmPath, nil, "submitted-bearer", http.StatusUnauthorized)
	post(guardAlias, ObservationBeginPath, nil, "submitted-bearer", http.StatusUnauthorized)
	post(plan, ObservationSealPath, nil, "submitted-bearer", http.StatusUnauthorized)
	grpcProfile, err := grpc.NewClient("localhost:"+port, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{profile}, MinVersion: tls.VersionTLS12,
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer grpcProfile.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	grpcCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer submitted-bearer")
	_, err = ioriv1.NewInternalControllerServiceClient(grpcProfile).GetTarget(grpcCtx, &ioriv1.GetTargetRequest{})
	if status.Code(err) != codes.Unauthenticated || iamCalls.Load() != 0 {
		t.Fatalf("a Profile claim credential reached ordinary controller admission: %v", err)
	}
	post(plan, ObservationPlanClaimPath, effectClaim, "", http.StatusBadRequest)
	noPrior := claim
	noPrior.Predecessors = nil
	post(plan, ObservationPlanClaimPath, noPrior, "", http.StatusBadRequest)
	wrongRole := claim
	wrongRole.Opening = effectClaim.Opening
	post(plan, ObservationPlanClaimPath, wrongRole, "", http.StatusForbidden)
	wrongStep := claim
	wrongStep.Step = 3
	post(plan, ObservationPlanClaimPath, wrongStep, "", http.StatusForbidden)
	wrongSelector := claim
	wrongSelector.Selector = "sha256:" + strings.Repeat("b", 64)
	post(plan, ObservationPlanClaimPath, wrongSelector, "", http.StatusForbidden)
	forged := claim
	forged.Predecessors = append([]workloadobservation.ObservationOutcome(nil), claim.Predecessors...)
	forged.Predecessors[0].Receipt = claim.Opening
	post(plan, ObservationPlanClaimPath, forged, "", http.StatusForbidden)

	// Even a configured transport pin may not reuse an observation signing key.
	planSignAlias := issuePlanPeerWithKey(t, ca, 58, planURI, planReceiptKey)
	keyAliasSlot, keyAlias := slot, *slot.Plan
	keyAlias.PeerKeySHA256 = sha256.Sum256(planSignAlias.Leaf.RawSubjectPublicKeyInfo)
	keyAliasSlot.Plan = &keyAlias
	keyAliasHandler, err := NewScopedObservationHandler(verifier, authorize, []ScopedObservationSlot{keyAliasSlot})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := json.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	aliased := httptest.NewRequest(http.MethodPost, ObservationPlanClaimPath, bytes.NewReader(packet))
	aliased.Header.Set("Content-Type", "application/json")
	aliased.ProtoMajor = 2
	aliased.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{planSignAlias.Leaf},
		VerifiedChains: [][]*x509.Certificate{{planSignAlias.Leaf, ca.Leaf}}}
	aliasReply := httptest.NewRecorder()
	keyAliasHandler.ServeHTTP(aliasReply, aliased)
	if aliasReply.Code != http.StatusForbidden || journal.planCalls.Load() != 0 {
		t.Fatal("a wrong peer, key, selector or predecessor reserved the Plan step")
	}

	// The Effect receipt is valid and its late check has a reservation. The
	// successful live authorization is still missing, so Plan gets no grant.
	post(plan, ObservationPlanClaimPath, claim, "", http.StatusServiceUnavailable)
	if journal.planCalls.Load() != 1 {
		t.Fatal("Plan did not take the acceptance-aware CAS path")
	}
	if err := journal.AcceptConfirmation(t.Context(), journal.window, claim.Predecessors[0].Claim); err != nil {
		t.Fatal(err)
	}

	client, err := NewObservationPlanClient(ownerhttp.Config{Origin: origin, PeerURI: apiURI.String(),
		RootCAs: roots, ClientCertificate: plan, Timeout: 2 * time.Second}, slot.ID)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := client.Claim(t.Context(), claim.Opening, claim.Step, claim.Selector, claim.Predecessors)
	if err != nil {
		t.Fatal(err)
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: planFixtureOwner}
	opened, err := slot.Openings.Verify(time.Now(), claim.Opening, owner, claim.Step, claim.Selector)
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := slot.Openings.VerifyReservation(time.Now(), signed, opened)
	if err != nil || reserved.Claim.Step != 2 {
		t.Fatalf("returned reservation does not bind the Plan step: %v", err)
	}
	post(plan, ObservationPlanClaimPath, claim, "", http.StatusServiceUnavailable)
	if iamCalls.Load() != 0 || journal.planCalls.Load() != 3 {
		t.Fatalf("Plan affected IAM or did not enforce one-use CAS: IAM=%d Plan=%d", iamCalls.Load(), journal.planCalls.Load())
	}
}

func issuePlanPeerWithKey(t *testing.T, ca tls.Certificate, serial int64, uri *url.URL, key crypto.Signer) tls.Certificate {
	t.Helper()
	template := x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter,
		URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &template, ca.Leaf, key.Public(), ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
