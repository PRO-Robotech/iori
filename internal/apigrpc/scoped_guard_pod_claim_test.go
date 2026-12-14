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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestScopedGuardPodClaimAcrossPrivateHTTP2(t *testing.T) {
	fixture := newGuardPodClaimFixture(t)
	ca := issueCertificate(t, 81, nil, 0)
	apiURI, _ := url.Parse("spiffe://site.test/pod-claim-api")
	guardURI, _ := url.Parse(fixture.guardProfile.PeerURI)
	effectURI, _ := url.Parse(fixture.slot.Profile.PeerURI)
	api := issueCertificate(t, 82, &ca, x509.ExtKeyUsageServerAuth, apiURI)
	guard := issueCertificate(t, 83, &ca, x509.ExtKeyUsageClientAuth, guardURI)
	effect := issueCertificate(t, 84, &ca, x509.ExtKeyUsageClientAuth, effectURI)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)

	var credentialCalls, acceptedBearers, ownerChecks atomic.Int32
	verify := scopedGuardWireVerifier(func(_ context.Context, leaf *x509.Certificate, bearer string) (access.Actor, error) {
		profile := fixture.guardProfile
		switch {
		case leaf.Equal(effect.Leaf) && bearer == "effect.current":
			profile = fixture.slot.Profile
		case leaf.Equal(guard.Leaf) && bearer == "guard.wrong-profile":
			profile = fixture.slot.Profile
		case leaf.Equal(guard.Leaf) && bearer == "guard.manual":
		case leaf.Equal(guard.Leaf) && strings.HasPrefix(bearer, "guard.fresh."):
			number, err := strconv.ParseInt(strings.TrimPrefix(bearer, "guard.fresh."), 10, 32)
			prior := acceptedBearers.Load()
			if err != nil || int32(number) != prior+1 || !acceptedBearers.CompareAndSwap(prior, int32(number)) {
				return access.Actor{}, access.ErrUnauthenticated
			}
		default:
			return access.Actor{}, access.ErrUnauthenticated
		}
		return access.Actor{SubjectID: profile.SubjectID, ClientID: profile.ClientID, AccountID: profile.AccountID,
			ExpiresAt: time.Now().Add(time.Minute)}, nil
	})
	handler, err := NewScopedObservationHandler(verify, func(context.Context, workloadobservation.ObservationTarget) error {
		ownerChecks.Add(1)
		return access.ErrUnavailable
	}, []ScopedObservationSlot{fixture.slot})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewObservedWithScopedObservation(api, roots, verify, testController{}, testOperations{}, nil, nil, handler)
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
	origin := "https://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	guardClient, err := NewObservationGuardClient(ObservationOwnerClientConfig{
		Owner: ownerhttp.Config{Origin: origin, PeerURI: apiURI.String(), RootCAs: roots, ClientCertificate: guard, Timeout: 2 * time.Second},
		Slot:  fixture.slot.ID, Credential: func(context.Context) (string, error) {
			return fmt.Sprintf("guard.fresh.%d", credentialCalls.Add(1)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	request, proof := fixture.signedOperation(t)
	opened, err := guardClient.Begin(t.Context(), proof)
	if err != nil {
		t.Fatal(err)
	}
	proofDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(proof)))
	view, err := fixture.slot.Openings.VerifyGuardOpeningsForRequest(time.Now(), opened, request, proofDigest)
	if err != nil {
		t.Fatal(err)
	}
	render := view.RenderTarget()
	if render == nil || view.Target().RenderTargetDigest == "" || render.GetCurrent().GetSpec() == nil ||
		render.GetCurrent().GetSpecDigest() != fixture.target.GetCurrent().GetSpecDigest() {
		t.Fatal("signed opening did not carry verified rendering inputs")
	}
	tamperedRender := opened
	tamperedRender.RenderTarget = bytes.Clone(opened.RenderTarget)
	tamperedRender.RenderTarget[0] ^= 1
	if _, err := fixture.slot.Openings.VerifyGuardOpeningsForRequest(time.Now(), tamperedRender, request, proofDigest); err == nil {
		t.Fatal("Guard verified a modified rendering envelope")
	}

	effectStep, _ := view.Step(1)
	effectOutcome, effectReservation := fixture.signedStep(t, effectStep, fixture.receipts[0], nil)
	fixture.accept(t, effectStep, effectReservation)
	projectionStep, _ := view.Step(2)
	projectionOutcome, projectionReservation := fixture.signedStep(t, projectionStep, fixture.receipts[1],
		[]workloadobservation.ObservationOutcome{effectOutcome})
	podStep, ok := view.Step(3)
	if !ok {
		t.Fatal("missing signed Pod step")
	}
	claim := ObservationClaimRequest{Slot: fixture.slot.ID, Opening: opened.Openings[2], Step: 3, Selector: podStep.SelectorDigest(),
		Predecessors: []workloadobservation.ObservationOutcome{projectionOutcome}}
	post := func(certificate tls.Certificate, bearer string, payload ObservationClaimRequest, want int) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		transport := &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{RootCAs: roots,
			Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}}
		defer transport.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+ObservationGuardPodClaimPath, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		got, err := (&http.Client{Transport: transport, Timeout: 2 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Body.Close()
		body, err := io.ReadAll(got.Body)
		if err != nil || got.ProtoMajor != 2 || got.StatusCode != want || bytes.Contains(body, []byte("reservation")) {
			t.Fatalf("Pod claim got HTTP/%d status %d, want %d with no reservation: %v", got.ProtoMajor, got.StatusCode, want, err)
		}
	}
	post(effect, "effect.current", claim, http.StatusUnauthorized)
	post(guard, "guard.wrong-profile", claim, http.StatusUnauthorized)
	post(guard, "guard.revoked", claim, http.StatusUnauthorized)
	forged := claim
	forged.Predecessors = slices.Clone(claim.Predecessors)
	forged.Predecessors[0].Receipt = effectOutcome.Receipt
	post(guard, "guard.manual", forged, http.StatusForbidden)
	if fixture.journal.claimAttempts.Load() != 0 {
		t.Fatal("wrong profile or forged predecessor reached the durable Pod claim")
	}
	post(guard, "guard.manual", claim, http.StatusServiceUnavailable)
	if fixture.journal.claimAttempts.Load() != 1 {
		t.Fatal("an authentic but unaccepted projection did not go through the native gate")
	}
	fixture.accept(t, projectionStep, projectionReservation)

	reservation, err := guardClient.Claim(t.Context(), claim.Opening, claim.Step, claim.Selector, claim.Predecessors)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	reserved, err := fixture.slot.Openings.VerifyReservation(now, reservation, podStep)
	if err != nil || podStep.VerifyClaim(now, claim.Predecessors, reserved.Claim) != nil ||
		podStep.VerifyClaim(now, forged.Predecessors, reserved.Claim) == nil {
		t.Fatalf("returned reservation did not commit the exact Projection receipt: %v", err)
	}
	post(guard, "guard.fresh.2", claim, http.StatusUnauthorized)
	if replay, err := guardClient.Claim(t.Context(), claim.Opening, claim.Step, claim.Selector, claim.Predecessors); replay != "" || !errors.Is(err, ownerhttp.ErrUnavailable) {
		t.Fatalf("replay produced a reservation: %v", err)
	}
	pod := signGuardPodOutcome(t, fixture.receipts[2], reserved)
	ok, err = guardClient.Seal(t.Context(), opened.CloseHandle, []workloadobservation.ObservationOutcome{effectOutcome, projectionOutcome, pod})
	if err != nil || !ok || acceptedBearers.Load() != 4 || credentialCalls.Load() != 4 ||
		fixture.journal.claimAttempts.Load() != 3 || ownerChecks.Load() != 0 {
		t.Fatalf("signed Pod lifecycle did not preserve fresh credentials or acceptance: confirmed=%v error=%v", ok, err)
	}
}

type guardPodClaimFixture struct {
	slot         ScopedObservationSlot
	guardProfile ControllerProfile
	target       *ioriv1.ControllerTarget
	endpoint     vaultkv.Endpoint
	journal      *guardPodClaimJournal
	receipts     [3]*workloadobservation.OwnerReceiptSigner
	proofSigner  *workloadgrant.Signer
}

func newGuardPodClaimFixture(t *testing.T) guardPodClaimFixture {
	t.Helper()
	address := store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001"}
	key := workloadfence.Key{InstallationID: "installation-a", OwnerID: "effect-a", TargetID: "target-a", Address: address}
	pin := workloadobservation.ObservationOpeningScopePin{Address: address, ClusterID: "cluster-a", ControllerID: "controller",
		WorkloadTargetID: key.TargetID, ComponentID: "web"}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	effect := ControllerProfile{PeerURI: "spiffe://site.test/effect", ClientID: "effect-client", SubjectID: "service_account:controller", AccountID: address.AccountID}
	guard := effect
	guard.PeerURI, guard.ClientID = "spiffe://site.test/guard", "guard-client"
	owners := []workloadobservation.ReceiptOwner{
		{Role: workloadobservation.ReceiptEffectRole, Identity: "spiffe://site.test/effect-receipt"},
		{Role: workloadobservation.ReceiptProjectionRole, Identity: "spiffe://site.test/projection-receipt"},
		{Role: workloadobservation.ReceiptGuardRole, Identity: "spiffe://site.test/pod-receipt"},
	}
	var receipts [3]*workloadobservation.OwnerReceiptSigner
	var steps []workloadobservation.ObservationStep
	for i, owner := range owners {
		secret := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(21 + i)}, ed25519.SeedSize))
		receipt, err := workloadobservation.NewOwnerReceiptSigner(owner, "receipt-key", secret)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, "receipt-key", secret.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		receipts[i] = receipt
		step := workloadobservation.ObservationStep{Verifier: verifier}
		if i != 0 {
			step.Predecessors = []uint16{uint16(i)}
		}
		steps = append(steps, step)
	}
	graph, err := workloadobservation.NewObservationGraph(key.InstallationID, guard.PeerURI, steps)
	if err != nil {
		t.Fatal(err)
	}
	journal := &guardPodClaimJournal{}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/pod-claim-api",
		KeyID: "opening-key", Scope: pin, Authority: journal.Authority()}
	secret := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
	signer, err := workloadobservation.NewObservationOpeningSigner(trust, secret)
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, secret.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	decl, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: pin.ComponentID, Kind: "web", Image: "registry.site.test/apps/web@" + scopedTestDigest,
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/ready"},
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	_, targets, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	target := &ioriv1.ControllerTarget{PlanState: "usable", ProtectedTargetsDigest: targets,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}},
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 4, Revision: proto.Int64(7),
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		Current: &ioriv1.SpecSnapshot{Revision: 7, NormalizationVersion: spec.Version3, SpecDigest: decl.Digest, Spec: decl.Spec},
	}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: pin.ClusterID, ComponentID: pin.ComponentID, ControllerID: pin.ControllerID, Endpoint: endpoint,
		Graph: graph, Slots: 1, Journal: journal, Targets: scopedTargetFixture{target: target},
		RenderTarget: true, RequireProjectionAcceptance: true,
		Selectors: func(target workloadobservation.ObservationTarget, read workloadobservation.GuardReadScope) ([]string, error) {
			selected := []string{scopedTestDigest}
			for i, owner := range owners[1:] {
				digest, err := workloadobservation.GuardSelectorDigest(uint16(i+2), owner, target, read)
				if err != nil {
					return nil, err
				}
				selected = append(selected, digest)
			}
			return selected, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	proofConfig := workloadgrant.Config{InstallationID: key.InstallationID, ClusterID: pin.ClusterID,
		ProfileID: "profile-a", ProfileDigest: scopedTestDigest, Audience: "https://guard.example",
		OAuthIssuer: "https://kaname.example", VaultAudience: "vault-audience", Endpoint: endpoint}
	proofKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, ed25519.SeedSize))
	proofSigner, err := workloadgrant.NewSigner(proofConfig, vaultgrant.SigningKey{Issuer: "https://delivery.example", KeyID: "operation-key", Key: proofKey})
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := workloadgrant.NewVerifier(proofConfig, vaultgrant.RoleKey{Issuer: "https://delivery.example", KeyID: "operation-key",
		Key: proofKey.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	slot := ScopedObservationSlot{ID: "pod-slot", Profile: effect, Owner: owners[0], Signer: signer, Openings: openings, Journal: journal,
		Guard: &ScopedGuardSlot{Profile: guard, PodStep: 3, Begin: func(ctx context.Context, compact string) (workloadobservation.GuardOpenings, error) {
			metadata, err := proofs.VerifySignedMetadata(time.Now(), compact)
			if err != nil {
				return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
			}
			return coordinator.BeginSigned(ctx, metadata, signer)
		}, Seal: func(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
			return coordinator.SealSigned(ctx, handle, openings, outcomes)
		}}}
	return guardPodClaimFixture{slot: slot, guardProfile: guard, target: target, endpoint: endpoint, journal: journal,
		receipts: receipts, proofSigner: proofSigner}
}

func (f guardPodClaimFixture) signedOperation(t *testing.T) (workloadgrant.Request, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	scope := workloaddelivery.Scope{InstallationID: "installation-a", ClusterID: "cluster-a", AccountID: "account-a",
		ProjectID: "project-a", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		ComponentID: "web", NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(), ProfileID: "profile-a",
		ProfileDigest: scopedTestDigest, LaunchPlanDigest: scopedTestDigest, AssignmentGeneration: "4", Revision: "7"}
	request := workloadgrant.Request{AttemptID: uuid.NewString(), StartedAt: now, Deadline: now.Add(vaultkv.MaxOperationTime),
		Endpoint: f.endpoint, Reference: workloaddelivery.Reference{Path: "config/data/setting", Version: "1"}, Keys: []string{"mode"},
		Approval: workloadgrant.Approval{Scope: scope, AuditID: uuid.NewString(), PodOwnerUID: uuid.NewString(), RootControllerUID: uuid.NewString(),
			Query: workloadgrant.ApprovalQuery{PodName: "web-pod", PodUID: uuid.NewString(), ProfileID: scope.ProfileID,
				LaunchPlanDigest: scope.LaunchPlanDigest, MaterialDigest: scopedTestDigest},
			FenceTargetID: "target-a", ProtectedTargetsDigest: f.target.ProtectedTargetsDigest,
			FenceInventoryDigest: scopedTestDigest, ACLDigest: scopedTestDigest,
			Projection: vaultgrant.AppliedProjection{Revision: "9", Digest: scopedTestDigest}, ProfileTokenAudience: "profile-audience",
			VaultAudience: "vault-audience", ServiceAccountID: "workload-account", ClientID: "workload-client"},
		Token: vaultgrant.ProtectedToken{Issuer: "https://kaname.example", Audience: "vault-audience", Digest: sha256.Sum256([]byte("fixture workload bearer")),
			Actor: access.Actor{SubjectID: "service_account:workload-account", ClientID: "workload-client", AccountID: scope.AccountID,
				ExpiresAt: now.Add(time.Minute)}},
	}
	compact, err := f.proofSigner.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	return request, compact
}

func (f guardPodClaimFixture) signedStep(t *testing.T, step workloadobservation.VerifiedObservationOpening,
	signer *workloadobservation.OwnerReceiptSigner, predecessors []workloadobservation.ObservationOutcome,
) (workloadobservation.ObservationOutcome, string) {
	t.Helper()
	reserved, signed, err := f.slot.Signer.ClaimAndSign(t.Context(), f.journal, time.Now(), step, predecessors)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.slot.Openings.ConfirmReservation(t.Context(), f.journal, time.Now(), signed, step); err != nil {
		t.Fatal(err)
	}
	return signGuardPodOutcome(t, signer, reserved), signed
}

func (f guardPodClaimFixture) accept(t *testing.T, step workloadobservation.VerifiedObservationOpening, signed string) {
	t.Helper()
	if err := f.slot.Openings.AcceptReservation(t.Context(), f.journal, time.Now(), signed, step); err != nil {
		t.Fatal(err)
	}
}

func signGuardPodOutcome(t *testing.T, signer *workloadobservation.OwnerReceiptSigner,
	reserved workloadobservation.ReservedObservationStep,
) workloadobservation.ObservationOutcome {
	t.Helper()
	now := time.Now().UTC()
	receipt, err := signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, MeasuredAt: now, ResultDigest: scopedTestDigest})
	if err != nil {
		t.Fatal(err)
	}
	return workloadobservation.ObservationOutcome{Claim: reserved.Claim, MeasuredAt: now, ResultDigest: scopedTestDigest, Receipt: receipt}
}

// guardPodClaimJournal models the exact native accepted-claim CAS. Transport,
// opening signatures, dependency binding and signed Seal run production code.
type guardPodClaimJournal struct {
	mu            sync.Mutex
	window        walauthority.ObservationWindow
	claims        [4]walauthority.ObservationClaim
	confirmed     [4]bool
	accepted      [4]bool
	sealed        bool
	claimAttempts atomic.Int32
}

func (*guardPodClaimJournal) Authority() [sha256.Size]byte {
	return sha256.Sum256([]byte("guard Pod journal fixture"))
}

func (*guardPodClaimJournal) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	return walauthority.ObservationEpoch{}, nil
}

func (j *guardPodClaimJournal) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch,
) (walauthority.ObservationWindow, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(openings) != 1 || j.window.ID != uuid.Nil {
		return walauthority.ObservationWindow{}, walauthority.ErrObservationConflict
	}
	j.window = walauthority.ObservationWindow{ObservationOpening: openings[0], ID: uuid.New(), Authority: j.Authority(),
		AdmissionRevision: 1, LeaseID: 1}
	j.window.Deadline = j.window.Deadline.UTC()
	return j.window, nil
}

func (j *guardPodClaimJournal) CheckObservationEpoch(_ context.Context, window walauthority.ObservationWindow) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	window.Deadline = window.Deadline.UTC()
	if window != j.window {
		return walauthority.ErrObservationConflict
	}
	return nil
}

func (j *guardPodClaimJournal) Claim(_ context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return j.claim(window, step, binding, predecessors, false)
}

func (j *guardPodClaimJournal) ClaimAfterAcceptance(_ context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	j.claimAttempts.Add(1)
	return j.claim(window, step, binding, predecessors, true)
}

func (j *guardPodClaimJournal) claim(window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim, accepted bool,
) (walauthority.ObservationClaim, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	window.Deadline = window.Deadline.UTC()
	if j.sealed || window != j.window || step == 0 || int(step) >= len(j.claims) || j.claims[step].Step != 0 ||
		(accepted && (step != 3 || len(predecessors) != 1 || predecessors[0].Step != 2)) {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	for _, predecessor := range predecessors {
		if predecessor.Step >= step || j.claims[predecessor.Step] != predecessor || (accepted && !j.accepted[predecessor.Step]) {
			return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
		}
	}
	claim := walauthority.ObservationClaim{Step: step, Nonce: uuid.New(), Binding: binding, ClaimedAt: time.Now().UTC()}
	j.claims[step] = claim
	return claim, nil
}

func (j *guardPodClaimJournal) Confirm(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	window.Deadline = window.Deadline.UTC()
	if j.sealed || window != j.window || claim.Step == 0 || int(claim.Step) >= len(j.claims) ||
		j.claims[claim.Step] != claim || j.confirmed[claim.Step] {
		return walauthority.ErrObservationConflict
	}
	j.confirmed[claim.Step] = true
	return nil
}

func (j *guardPodClaimJournal) AcceptConfirmation(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	window.Deadline = window.Deadline.UTC()
	if j.sealed || window != j.window || claim.Step == 0 || int(claim.Step) >= len(j.claims) ||
		j.claims[claim.Step] != claim || !j.confirmed[claim.Step] || j.accepted[claim.Step] {
		return walauthority.ErrObservationConflict
	}
	j.accepted[claim.Step] = true
	return nil
}

func (*guardPodClaimJournal) SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [32]byte) error {
	return errors.New("signed Guard Pod test requires accepted Effect and Projection")
}

func (j *guardPodClaimJournal) SealConfirmedOnce(_ context.Context, window walauthority.ObservationWindow,
	claims []walauthority.ObservationClaim, _ [32]byte, accepted []uint16,
) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	window.Deadline = window.Deadline.UTC()
	if j.sealed || window != j.window || !slices.Equal(claims, j.claims[1:]) ||
		!slices.Equal(accepted, []uint16{1, 2}) || !j.accepted[1] || !j.accepted[2] {
		return walauthority.ErrObservationConflict
	}
	j.sealed = true
	return nil
}
