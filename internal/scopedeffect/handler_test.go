// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testCaller   = "spiffe://site.test/guard"
	testEffect   = "spiffe://site.test/effect"
	testSelector = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestScopedEffectHandlerRequiresExactSignedReservationBeforePhysicalRead(t *testing.T) {
	for _, tc := range []struct {
		name            string
		unverified      bool
		wrongPeer       bool
		wrongStep       bool
		bearerHeader    bool
		badPacket       bool
		wrongSelector   bool
		expire          bool
		expirePeer      bool
		claimError      error
		badReservation  bool
		physicalError   error
		readBeforeClaim bool
		wantStatus      int
		wantCalls       []string
	}{
		{name: "verified readback", wantStatus: 200, wantCalls: []string{"claim", "physical"}},
		{name: "unverified certificate", unverified: true, wantStatus: 403},
		{name: "different peer", wrongPeer: true, wantStatus: 403},
		{name: "uninstalled step", wrongStep: true, wantStatus: 403},
		{name: "caller bearer header", bearerHeader: true, wantStatus: 403},
		{name: "duplicate field", badPacket: true, wantStatus: 400},
		{name: "signed but inexact selector", wrongSelector: true, wantStatus: 503},
		{name: "expired opening", expire: true, wantStatus: 503},
		{name: "caller certificate expires during observation", expirePeer: true, wantStatus: 503, wantCalls: []string{"claim", "physical"}},
		{name: "claim did not commit", claimError: errors.New("internal claim dependency detail"), wantStatus: 503, wantCalls: []string{"claim"}},
		{name: "forged reservation", badReservation: true, wantStatus: 503, wantCalls: []string{"claim"}},
		{name: "native readback unavailable", physicalError: workloadfence.ErrDenied, wantStatus: 503, wantCalls: []string{"claim", "physical"}},
		{name: "measurement predates confirmed claim", readBeforeClaim: true, wantStatus: 503, wantCalls: []string{"claim", "physical"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEffectFixture(t, tc.wrongSelector)
			readDeadline := f.deadline
			if tc.expirePeer {
				readDeadline = f.deadline.Add(-time.Second)
			}
			var peerExpired bool
			var calls []string
			var reservation workloadobservation.ReservedObservationStep
			var signed string
			f.config.Claims = testClaimClient(func(ctx context.Context, opening string, step uint16, selector string,
				predecessors []workloadobservation.ObservationOutcome) (string, error) {
				calls = append(calls, "claim")
				if opening != f.packet.Opening || step != 1 || selector != f.packet.SelectorDigest || len(predecessors) != 0 {
					t.Fatal("claim dependency received a different opening, step or selector")
				}
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(readDeadline) {
					t.Fatal("claim did not inherit the effective peer/opening deadline")
				}
				if tc.claimError != nil {
					return "", tc.claimError
				}
				if tc.badReservation {
					return "forged-reservation", nil
				}
				verified, err := f.config.Openings.Verify(time.Now(), opening,
					workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: testEffect}, step, selector)
				if err != nil {
					t.Fatal(err)
				}
				reservation, signed, err = f.openingSigner.ClaimAndSign(ctx, f.journal, time.Now(), verified, predecessors)
				return signed, err
			})
			h, err := newHandler(f.config, testEffectReader(func(ctx context.Context, key workloadfence.Key,
				pair workloadfence.Pair) (workloadfence.Observation, error) {
				calls = append(calls, "physical")
				permit, ok := ScopedEffectPermitFromContext(ctx)
				if !ok || permit != (ScopedEffectPermit{Opening: f.packet.Opening, Reservation: signed, SelectorDigest: f.packet.SelectorDigest, Step: 1}) ||
					key != f.config.Key || pair != f.pair {
					t.Fatal("physical owner received a different reservation or fence scope")
				}
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(readDeadline) {
					t.Fatal("physical reader did not inherit the effective peer/opening deadline")
				}
				if tc.physicalError != nil {
					return workloadfence.Observation{}, tc.physicalError
				}
				measured := time.Now().UTC()
				if tc.readBeforeClaim {
					measured = reservation.Claim.ClaimedAt.Add(-time.Nanosecond)
				}
				peerExpired = tc.expirePeer
				return workloadfence.Observation{State: workloadfence.Open, SnapshotID: "fence-native",
					InventoryDigest: testSelector, MeasuredAt: measured, ReadAt: time.Now().UTC(), InstalledAt: measured.Add(-time.Minute)}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if tc.expire {
				h.now = func() time.Time { return f.deadline.Add(time.Millisecond) }
			}
			if tc.expirePeer {
				h.now = func() time.Time {
					if peerExpired {
						return readDeadline
					}
					return time.Now()
				}
			}
			if tc.wrongStep {
				f.packet.Step = 2
			}
			raw, err := f.packet.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if tc.badPacket {
				raw = append(raw[:len(raw)-1], []byte(`,"version":1}`)...)
			}
			r := httptest.NewRequest(http.MethodPost, Path, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			if tc.bearerHeader {
				r.Header.Set("Authorization", "Bearer omitted")
			}
			peer := testCaller
			if tc.wrongPeer {
				peer = "spiffe://site.test/foreign"
			}
			r.TLS = effectPeer(t, peer)
			if tc.expirePeer {
				r.TLS.PeerCertificates[0].NotAfter = readDeadline
			}
			if tc.unverified {
				r.TLS.VerifiedChains = nil
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.wantStatus || !slices.Equal(calls, tc.wantCalls) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d calls=%v, want %d %v", w.Code, calls, tc.wantStatus, tc.wantCalls)
			}
			if w.Code != http.StatusOK {
				if strings.Contains(w.Body.String(), "internal claim dependency detail") {
					t.Fatal("response disclosed an internal dependency error")
				}
				return
			}
			response, outcome, err := DecodeResponse(w.Body.Bytes(), f.selection)
			if err != nil || outcome.Claim != reservation.Claim {
				t.Fatalf("invalid canonical effect response or claim: %v", err)
			}
			expected := workloadobservation.OwnerReceipt{Slot: reservation.Slot, ResultDigest: outcome.ResultDigest, MeasuredAt: outcome.MeasuredAt}
			if _, err := f.receiptVerifier.Verify(time.Now(), reservation.Claim.ClaimedAt, outcome.Receipt, expected); err != nil {
				t.Fatal(err)
			}
			response.Result.SnapshotID = "changed-fence"
			expected.ResultDigest, err = response.Result.Digest()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.receiptVerifier.Verify(time.Now(), reservation.Claim.ClaimedAt, outcome.Receipt, expected); err == nil {
				t.Fatal("receipt verified altered physical fence metadata")
			}
		})
	}
}

func TestLateObservationAuthorityOnlyConfirmsTheCheckedPhysicalScope(t *testing.T) {
	key := workloadfence.Key{InstallationID: "install-a", OwnerID: "owner-a", TargetID: "workload-a",
		Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}}
	pair := workloadfence.Pair{Generation: 3, Revision: 4, TargetsDigest: testSelector}
	const controller = "controller-a"
	for _, tc := range []struct {
		name         string
		noPermit     bool
		expired      bool
		wrongKey     bool
		wrongPair    bool
		wrongControl bool
		installed    bool
		metadata     bool
		wrongPhase   bool
		confirmError error
		wantErr      error
		wantConfirms int
	}{
		{name: "exact fence", wantConfirms: 1},
		{name: "missing context permit", noPermit: true, wantErr: workloadfence.ErrUnavailable},
		{name: "expired reservation", expired: true, wantErr: workloadfence.ErrUnavailable},
		{name: "different key", wrongKey: true, wantErr: workloadfence.ErrDenied},
		{name: "different pair", wrongPair: true, wantErr: workloadfence.ErrDenied},
		{name: "different controller", wrongControl: true, wantErr: workloadfence.ErrDenied},
		{name: "installed fence", installed: true, wantErr: workloadfence.ErrDenied},
		{name: "metadata fence", metadata: true, wantConfirms: 1},
		{name: "metadata permit with Guard authority", wrongPhase: true, wantErr: workloadfence.ErrDenied},
		{name: "Guard permit with metadata authority", metadata: true, wrongPhase: true, wantErr: workloadfence.ErrDenied},
		{name: "confirmation denied", confirmError: workloadfence.ErrDenied, wantErr: workloadfence.ErrUnavailable, wantConfirms: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(time.Second)
			if tc.expired {
				deadline = time.Now().Add(-time.Second)
			}
			ctx := t.Context()
			permit := ScopedEffectPermit{Opening: "signed-opening", Reservation: "signed-claim", Step: 4, SelectorDigest: testSelector}
			if tc.metadata != tc.wrongPhase {
				permit.Step = 5
			}
			if !tc.noPermit {
				ctx = context.WithValue(ctx, permitKey{}, checkedPermit{
					ScopedEffectPermit: permit, key: key, pair: pair, controller: controller, deadline: deadline, metadata: permit.Step == 5,
				})
			}
			var confirms int
			newAuthority := NewLateObservationAuthority
			if tc.metadata {
				newAuthority = NewProjectionMetadataLateObservationAuthority
			}
			late, err := newAuthority(testConfirmationClient(
				func(ctx context.Context, opening, reservation string, step uint16, selector string) error {
					confirms++
					if opening != permit.Opening || reservation != permit.Reservation || step != permit.Step || selector != permit.SelectorDigest {
						t.Fatal("confirmation did not use the held signed opening and reservation")
					}
					if actual, ok := ctx.Deadline(); !ok || !actual.Equal(deadline) {
						t.Fatal("confirmation did not preserve the signed deadline")
					}
					return tc.confirmError
				}), key, controller)
			if err != nil {
				t.Fatal(err)
			}
			gotKey, gotPair, gotController, state := key, pair, controller, workloadfence.Open
			if tc.wrongKey {
				gotKey.TargetID = "different"
			}
			if tc.wrongPair {
				gotPair.Revision++
			}
			if tc.wrongControl {
				gotController = "different"
			}
			if tc.installed {
				state = workloadfence.Installed
			}
			if err := late.AuthorizeScopedObservation(ctx, gotKey, gotPair, gotController, state); err != tc.wantErr || confirms != tc.wantConfirms {
				t.Fatalf("confirm calls=%d err=%v, want %d %v", confirms, err, tc.wantConfirms, tc.wantErr)
			}
		})
	}
}

func TestProjectionMetadataSelectorsBindPhaseAndStep(t *testing.T) {
	f := newEffectFixture(t, false)
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: f.config.OwnerURI}
	opening, err := f.config.Openings.Verify(time.Now(), f.packet.Opening, owner, f.packet.Step, f.packet.SelectorDigest)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{f.packet.SelectorDigest: true}
	for _, step := range []uint16{1, 3, 5, 7} {
		digest, err := ProjectionMetadataSelectorDigest(f.config.Key, opening.Target(), step)
		if err != nil || seen[digest] {
			t.Fatalf("metadata step %d selector %q reused another step or phase: %v", step, digest, err)
		}
		seen[digest] = true
	}
	for _, step := range []uint16{0, 2, 4, 6, 8} {
		if _, err := ProjectionMetadataSelectorDigest(f.config.Key, opening.Target(), step); err == nil {
			t.Fatalf("accepted non-Effect metadata step %d", step)
		}
	}
}

type effectFixture struct {
	config          Config
	packet          Request
	selection       Selection
	pair            workloadfence.Pair
	deadline        time.Time
	journal         *testObservationJournal
	openingSigner   *workloadobservation.ObservationOpeningSigner
	receiptVerifier *workloadobservation.OwnerReceiptVerifier
}

func newEffectFixture(t *testing.T, wrongSelector bool) effectFixture {
	t.Helper()
	f := effectFixture{}
	key := workloadfence.Key{InstallationID: "install-a", OwnerID: "owner-a", TargetID: "workload-a",
		Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}}
	address := key.Address
	const cluster, controller, component = "cluster-a", "controller-a", "web"
	_, targetsDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid test inventory")
	}
	f.pair = workloadfence.Pair{Generation: 1<<54 + 3, Revision: 7, TargetsDigest: targetsDigest}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: testEffect}
	receiptKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	signer, err := workloadobservation.NewOwnerReceiptSigner(owner, "receipt-key", receiptKey)
	if err != nil {
		t.Fatal(err)
	}
	f.receiptVerifier, err = workloadobservation.NewOwnerReceiptVerifier(owner, "receipt-key", receiptKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	graph, err := workloadobservation.NewObservationGraph(key.InstallationID, testCaller, []workloadobservation.ObservationStep{{Verifier: f.receiptVerifier}})
	if err != nil {
		t.Fatal(err)
	}
	var authority = [32]byte{1}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/observation",
		KeyID: "opening-key", Authority: authority, Scope: workloadobservation.ObservationOpeningScopePin{
			Address: address, ClusterID: cluster, ControllerID: controller, WorkloadTargetID: key.TargetID, ComponentID: component,
		}}
	openingKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize))
	f.openingSigner, err = workloadobservation.NewObservationOpeningSigner(trust, openingKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadobservation.NewObservationOpeningVerifier(trust, openingKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	f.config = Config{Key: key, OwnerURI: owner.Identity, Callers: []Caller{{PeerURI: testCaller, Steps: []uint16{1}}},
		Openings: verifier, Signer: signer, Timeout: vaultkv.MaxOperationTime}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth}
	f.journal = &testObservationJournal{authority: authority}
	target := &testEffectTarget{controller: controller, account: address.AccountID, target: &ioriv1.ControllerTarget{PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: f.pair.Generation, Revision: proto.Int64(f.pair.Revision),
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		Current:          &ioriv1.SpecSnapshot{Revision: f.pair.Revision, SpecDigest: testSelector, NormalizationVersion: 1},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}}, ProtectedTargetsDigest: targetsDigest,
	}}
	coordinator, err := workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: cluster, ControllerID: controller, ComponentID: component, Endpoint: endpoint, Slots: 1,
		Journal: f.journal, Targets: target, Graph: graph,
		Selectors: func(current workloadobservation.ObservationTarget, _ workloadobservation.GuardReadScope) ([]string, error) {
			selection, err := SelectionFor(key, current)
			if err != nil {
				return nil, err
			}
			f.selection = selection
			digest, err := selection.Digest()
			if wrongSelector {
				digest = testSelector
			}
			f.packet.SelectorDigest = digest
			return []string{digest}, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	f.deadline = now.Add(vaultkv.MaxOperationTime)
	observation, err := coordinator.Begin(t.Context(), workloadgrant.Request{
		AttemptID: uuid.NewString(), StartedAt: now, Deadline: f.deadline, Endpoint: endpoint,
		Reference: workloaddelivery.Reference{Path: "kv/data/config", Version: "1"}, Keys: []string{"url"},
		Approval: workloadgrant.Approval{FenceTargetID: key.TargetID, Scope: workloaddelivery.Scope{
			InstallationID: key.InstallationID, ClusterID: cluster, ComponentID: component, AccountID: address.AccountID,
			ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(), ProfileID: "profile-a", ProfileDigest: testSelector,
			LaunchPlanDigest: testSelector, AssignmentGeneration: strconv.FormatInt(f.pair.Generation, 10), Revision: "7",
		}},
	}, testSelector)
	if err != nil {
		t.Fatal(err)
	}
	f.packet.Version, f.packet.Step = Version, 1
	f.packet.Opening, err = f.openingSigner.Sign(time.Now(), observation, f.packet.Step)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type testEffectTarget struct {
	controller, account string
	target              *ioriv1.ControllerTarget
}

func (t *testEffectTarget) BoundController() (string, string) { return t.controller, t.account }

func (t *testEffectTarget) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return t.target, nil
}

type testObservationJournal struct {
	workloadobservation.GuardObservationJournal
	authority [32]byte
}

func (j *testObservationJournal) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	return walauthority.ObservationEpoch{}, nil
}

func (j *testObservationJournal) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch) (walauthority.ObservationWindow, error) {
	return walauthority.ObservationWindow{ObservationOpening: openings[0], ID: uuid.New(),
		Authority: j.authority, AdmissionRevision: 1, LeaseID: 1}, nil
}

func (j *testObservationJournal) Claim(_ context.Context, _ walauthority.ObservationWindow, step uint16, binding [32]byte,
	_ []walauthority.ObservationClaim) (walauthority.ObservationClaim, error) {
	return walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}, nil
}

type testClaimClient func(context.Context, string, uint16, string, []workloadobservation.ObservationOutcome) (string, error)

func (f testClaimClient) Claim(ctx context.Context, opening string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome) (string, error) {
	return f(ctx, opening, step, selector, predecessors)
}

type testEffectReader func(context.Context, workloadfence.Key, workloadfence.Pair) (workloadfence.Observation, error)

func (f testEffectReader) Observe(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair) (workloadfence.Observation, error) {
	return f(ctx, key, pair)
}

type testConfirmationClient func(context.Context, string, string, uint16, string) error

func (f testConfirmationClient) Confirm(ctx context.Context, opening, reservation string, step uint16, selector string) error {
	return f(ctx, opening, reservation, step, selector)
}

func effectPeer(t *testing.T, peer string) *tls.ConnectionState {
	t.Helper()
	uri, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	caKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, ed25519.SeedSize))
	leafKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{14}, ed25519.SeedSize))
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "effect test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rawCA, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(rawCA)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
}
