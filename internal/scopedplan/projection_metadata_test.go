// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func currentMetadataTestProfile(context.Context) error { return nil }

func TestProjectionMetadataPlanRejectsMixedPhasesAndTamperedACLPredecessors(t *testing.T) {
	f := newMetadataPlanFixture(t)
	early := f.packet(1, nil)
	late := f.packet(5, nil)
	mixed := early
	mixed.Openings.After = late.Openings.After
	guard := early
	guard.Openings = f.open().Openings
	wrongChallenge := early
	wrongChallenge.Challenge = uuid.NewString()
	wrongVault := early
	wrongVault.Query.Vault.KVMount = "different-kv"
	for _, packet := range []projectionMetadataPlanRequest{late, mixed, guard, wrongChallenge, wrongVault} {
		f.serve(packet, http.StatusForbidden)
		if len(f.calls) != 0 {
			t.Fatalf("invalid metadata bracket reached live reads: %v", f.calls)
		}
	}

	opened := f.serve(early, http.StatusOK)
	first := f.readback(early, opened)
	step4 := workloadobservation.ProjectionMetadataTransitionStep
	opening, err := f.verifier.VerifyProjectionMetadata(time.Now(), f.signed.Openings[step4-1], f.projectionOwner, step4, planDigest("4"))
	if err != nil {
		t.Fatal(err)
	}
	reserved, reservation, err := f.issuer.ClaimAndSignProjectionMetadata(t.Context(), f, time.Now(), opening, first.Outcomes[2:])
	if err != nil {
		t.Fatal(err)
	}
	applied := workloadobservation.ProjectionMetadataAppliedACL{Revision: "2", Digest: f.query.ACLDigest}
	result, err := applied.ResultDigest(f.digest)
	if err != nil {
		t.Fatal(err)
	}
	transition := f.signOutcome(f.projectionSigner, reserved, result, time.Now().UTC())
	tampered := transition
	tampered.ResultDigest = planDigest("5")
	f.serve(f.packet(5, []workloadobservation.ObservationOutcome{tampered}), http.StatusForbidden)
	f.serve(f.packet(5, first.Outcomes[2:]), http.StatusForbidden)
	f.serve(f.packet(1, []workloadobservation.ObservationOutcome{transition}), http.StatusForbidden)
	if len(f.calls) != 0 {
		t.Fatalf("invalid predecessor reached live reads: %v", f.calls)
	}

	late = f.packet(5, []workloadobservation.ObservationOutcome{transition})
	f.serve(late, http.StatusServiceUnavailable)
	if !slices.Equal(f.calls, []string{"before"}) {
		t.Fatalf("unaccepted ACL predecessor reached Plan material: %v", f.calls)
	}
	if err := f.coordinator.AdvanceAcrossACL(t.Context(), f.digest, f.signed.Openings[step4-1], reservation,
		planDigest("4"), transition, f.verifier, currentMetadataTestProfile); err != nil {
		t.Fatal(err)
	}

	// A valid signature under the same journal claim still cannot substitute
	// for the exact ACL result that the metadata coordinator accepted.
	substitute := f.signOutcome(f.projectionSigner, reserved, planDigest("a"), time.Now().UTC())
	f.serve(f.packet(5, []workloadobservation.ObservationOutcome{substitute}), http.StatusServiceUnavailable)
	if !slices.Equal(f.calls, []string{"before"}) {
		t.Fatalf("unaccepted ACL result reached Plan material: %v", f.calls)
	}
	closing := f.serve(late, http.StatusOK)
	second := f.readback(late, closing)
	if !slices.Equal(f.calls, []string{"before", "claim", "store", "material", "after"}) ||
		second.Outcomes[0].Claim.Step != 5 || second.Outcomes[1].Claim.Step != 6 || second.Outcomes[2].Claim.Step != 7 {
		t.Fatalf("second metadata bracket did not perform the signed 5/6/7 read: %v", f.calls)
	}
}

func TestProjectionMetadataPlanNegativeRequiresClosingEffect(t *testing.T) {
	f := newMetadataPlanFixture(t)
	packet := f.packet(1, nil)
	f.missing = true
	reply := f.serve(packet, http.StatusOK)
	if reply.Version != projectionMetadataPacketVersion || reply.Status != missingOrMismatch || reply.Snapshot != nil || reply.Evidence != nil ||
		!slices.Equal(f.calls, []string{"before", "claim", "store", "after"}) {
		t.Fatalf("missing Plan did not return a fenced negative: %v", f.calls)
	}
	f.lateError = true
	f.serve(packet, http.StatusServiceUnavailable)
	if !slices.Equal(f.calls, []string{"before", "claim", "store", "after"}) {
		t.Fatalf("closing Effect failure was not checked on a missing Plan: %v", f.calls)
	}
}

func TestProjectionMetadataPlanTimingRecordsFailedClosingEffect(t *testing.T) {
	f := newMetadataPlanFixture(t)
	packet := f.packet(1, nil)
	f.lateError = true
	var output bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(prior) })

	f.serve(packet, http.StatusServiceUnavailable)
	var row map[string]any
	if err := json.Unmarshal(output.Bytes(), &row); err != nil || len(row) != 13 ||
		row[slog.MessageKey] != "Iori projection metadata Plan timing" ||
		row["phase"] != "opening" || row["stage"] != "after_effect" || row["outcome"] != "unavailable" {
		t.Fatal("failed Plan read did not emit the expected bounded stage timing")
	}
	for _, field := range []string{"before_effect_ms", "material_claim_ms", "material_ms", "after_effect_ms",
		"elapsed_ms", "remaining_at_start_ms", "remaining_ms"} {
		if ms, ok := row[field].(float64); !ok || ms < 0 || ms > 60_000 {
			t.Fatalf("invalid timing field %s", field)
		}
	}
	if bytes.Contains(output.Bytes(), []byte(packet.Challenge)) || bytes.Contains(output.Bytes(), []byte(f.digest)) ||
		bytes.Contains(output.Bytes(), []byte(packet.Openings.Before)) {
		t.Fatal("Plan timing disclosed signed graph input")
	}
}

type metadataPlanFixture struct {
	*planFixture
	scope            projectionMetadataPlanScope
	coordinator      *workloadobservation.ProjectionMetadataCoordinator
	handler          http.Handler
	peer             *tls.ConnectionState
	issuer           *workloadobservation.ObservationOpeningSigner
	verifier         *workloadobservation.ObservationOpeningVerifier
	projectionOwner  workloadobservation.ReceiptOwner
	projectionSigner *workloadobservation.OwnerReceiptSigner
	metadataEffect   *workloadobservation.OwnerReceiptSigner
	accepted         map[uint16]walauthority.ObservationClaim
	acceptedResult   [32]byte
	query            workloadobservation.ProjectionMetadataQuery
	challenge        string
	digest           string
	signed           workloadobservation.ProjectionMetadataOpenings
}

func newMetadataPlanFixture(t *testing.T) *metadataPlanFixture {
	t.Helper()
	f := &metadataPlanFixture{planFixture: newPlanFixture(t), accepted: make(map[uint16]walauthority.ObservationClaim)}
	key := f.config.Key
	const peerURI = "spiffe://site.test/projection-metadata-reader"
	f.peer = planTLSState(t, peerURI, fixtureKey(35))
	newOwner := func(role workloadobservation.ReceiptRole, uri string, seed byte) (*workloadobservation.OwnerReceiptSigner, *workloadobservation.OwnerReceiptVerifier) {
		t.Helper()
		owner := workloadobservation.ReceiptOwner{Role: role, Identity: uri}
		key := fixtureKey(seed)
		signer, err := workloadobservation.NewProjectionMetadataOwnerReceiptSigner(owner, "metadata-receipt", key)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := workloadobservation.NewProjectionMetadataOwnerReceiptVerifier(owner, "metadata-receipt", key.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		return signer, verifier
	}
	effect, effectVerifier := newOwner(workloadobservation.ReceiptEffectRole, effectOwner, 11)
	plan, planVerifier := newOwner(workloadobservation.ReceiptPlanRole, planOwner, 12)
	f.projectionOwner = workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptProjectionRole, Identity: "spiffe://site.test/projection"}
	projection, projectionVerifier := newOwner(f.projectionOwner.Role, f.projectionOwner.Identity, 15)
	f.metadataEffect, f.projectionSigner = effect, projection
	graph, err := workloadobservation.NewProjectionMetadataObservationGraph(key.InstallationID, f.projectionOwner.Identity,
		effectVerifier, planVerifier, projectionVerifier)
	if err != nil {
		t.Fatal(err)
	}
	approval := f.req.Approval
	pin := workloadobservation.ObservationOpeningScopePin{Address: key.Address, ClusterID: approval.Scope.ClusterID,
		ControllerID: "controller-a", WorkloadTargetID: key.TargetID, ComponentID: approval.Scope.ComponentID}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/metadata-issuer",
		KeyID: "metadata-opening", Authority: f.Authority(), Scope: pin}
	f.issuer, err = workloadobservation.NewProjectionMetadataOpeningSigner(trust, fixtureKey(13))
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, err = workloadobservation.NewProjectionMetadataOpeningVerifier(trust, fixtureKey(13).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := planTLSState(t, "spiffe://site.test/projection-lifecycle", fixtureKey(36)).PeerCertificates[0]
	route := ProjectionMetadataRoute{Slot: "metadata-slot", CallerURI: peerURI,
		CallerKeySHA256: sha256.Sum256(f.peer.PeerCertificates[0].RawSubjectPublicKeyInfo), Identity: workloadobservation.ProjectionMetadataIdentity{
			PeerURI: lifecycle.URIs[0].String(), PeerKeySHA256: sha256.Sum256(lifecycle.RawSubjectPublicKeyInfo),
			SubjectID: "service_account:" + pin.ControllerID, ClientID: "metadata-client", AccountID: key.Address.AccountID,
		}, Vault: f.req.Endpoint, VaultAudience: approval.VaultAudience, ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID}
	f.scope, err = newProjectionMetadataPlanScope(key, planOwner, f.verifier, route)
	if err != nil {
		t.Fatal(err)
	}
	f.handler, err = NewProjectionMetadataHandler(ProjectionMetadataHandlerConfig{
		Key: key, OwnerURI: planOwner, Openings: f.verifier, Route: route, Effect: f, Claims: metadataPlanClaims{f},
		Plans: f, Material: f.config.Material, Signer: plan, Timeout: vaultkv.MaxOperationTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.coordinator, err = workloadobservation.NewProjectionMetadataCoordinator(workloadobservation.ProjectionMetadataCoordinatorConfig{
		Pin: pin, ProfileID: approval.Scope.ProfileID, ProfileDigest: approval.Scope.ProfileDigest, Slots: 1,
		Targets: f, Journal: f, Graph: graph,
		Selectors: func(target workloadobservation.ObservationTarget, request workloadobservation.ProjectionMetadataRequest) ([]string, error) {
			selectors := make([]string, 7)
			selectors[3] = planDigest("4")
			for _, step := range []uint16{1, 5} {
				layout, _ := workloadobservation.ProjectionMetadataPlanOpeningLayout(step)
				digests, err := f.scope.selectors(layout, target, request)
				if err != nil {
					return nil, err
				}
				copy(selectors[step-1:], digests[:])
			}
			return selectors, nil
		},
		ConfirmSealedTarget: func(context.Context, workloadobservation.ObservationTarget) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.challenge = uuid.NewString()
	f.query = workloadobservation.ProjectionMetadataQuery{
		Scope: approval.Scope, Vault: workloadobservation.ProjectionMetadataVault(route.Vault), FenceTargetID: key.TargetID,
		ProtectedTargetsDigest: approval.ProtectedTargetsDigest, FenceInventoryDigest: approval.FenceInventoryDigest,
		MaterialDigest: approval.Query.MaterialDigest, ACLDigest: approval.ACLDigest, VaultAudience: approval.VaultAudience,
		ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID,
	}
	f.digest, err = workloadobservation.ProjectionMetadataRequestDigest(route.Identity, route.Slot, f.challenge, f.query)
	if err != nil {
		t.Fatal(err)
	}
	f.signed, err = f.coordinator.BeginSigned(t.Context(), workloadobservation.ProjectionMetadataRequest{
		Digest: f.digest, Query: f.query, Deadline: time.Now().UTC().Truncate(time.Millisecond).Add(vaultkv.MaxOperationTime),
	}, f.issuer, currentMetadataTestProfile)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *metadataPlanFixture) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow, step uint16,
	binding [32]byte, predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	if len(predecessors) != 1 || f.accepted[predecessors[0].Step] != predecessors[0] {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	return f.planFixture.Claim(ctx, window, step, binding, predecessors)
}

func (f *metadataPlanFixture) ClaimAfterAcceptedObservationResult(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [32]byte, predecessor walauthority.ObservationClaim, result [32]byte,
) (walauthority.ObservationClaim, error) {
	if f.acceptedResult != result {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	return f.ClaimAfterAcceptance(ctx, window, step, binding, []walauthority.ObservationClaim{predecessor})
}

func (*metadataPlanFixture) CheckObservationEpoch(context.Context, walauthority.ObservationWindow) error {
	return nil
}

func (*metadataPlanFixture) Confirm(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error {
	return nil
}

func (*metadataPlanFixture) AcceptConfirmation(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error {
	return walauthority.ErrObservationInvalid
}

func (f *metadataPlanFixture) AcceptObservationResult(_ context.Context, _ walauthority.ObservationWindow,
	claim walauthority.ObservationClaim, result [32]byte,
) error {
	f.accepted[claim.Step], f.acceptedResult = claim, result
	return nil
}

func (*metadataPlanFixture) SealConfirmedWithObservationResultOnce(context.Context, walauthority.ObservationWindow,
	[]walauthority.ObservationClaim, [32]byte, []uint16, uint16, [32]byte,
) error {
	return walauthority.ErrObservationInvalid
}

type metadataPlanClaims struct{ f *metadataPlanFixture }

func (m metadataPlanClaims) Claim(ctx context.Context, compact string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome,
) (string, error) {
	f := m.f
	f.calls = append(f.calls, "claim")
	opening, err := f.verifier.VerifyProjectionMetadata(time.Now(), compact, f.scope.owner, step, selector)
	if err != nil {
		return "", err
	}
	_, signed, err := f.issuer.ClaimAndSignProjectionMetadata(ctx, f, time.Now(), opening, predecessors)
	return signed, err
}

func (f *metadataPlanFixture) ReadProjectionMetadata(ctx context.Context, compact string, target workloadobservation.ObservationTarget,
	step uint16, predecessors []workloadobservation.ObservationOutcome,
) (scopedeffect.Result, workloadobservation.ObservationOutcome, error) {
	if step == 1 || step == 5 {
		f.calls = append(f.calls, "before")
	} else {
		f.calls = append(f.calls, "after")
		if f.lateError {
			return scopedeffect.Result{}, workloadobservation.ObservationOutcome{}, walauthority.ErrObservationUnavailable
		}
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: effectOwner}
	selector, err := scopedeffect.ProjectionMetadataSelectorDigest(f.config.Key, target, step)
	if err != nil {
		f.t.Fatal(err)
	}
	opening, err := f.verifier.VerifyProjectionMetadata(time.Now(), compact, owner, step, selector)
	if err != nil {
		f.t.Fatal(err)
	}
	reserved, err := opening.Claim(ctx, f, time.Now(), predecessors)
	if err != nil {
		return scopedeffect.Result{}, workloadobservation.ObservationOutcome{}, err
	}
	f.accepted[step] = reserved.Claim
	selection, err := scopedeffect.SelectionFor(f.config.Key, target)
	if err != nil {
		f.t.Fatal(err)
	}
	now := time.Now().UTC()
	result := scopedeffect.Result{Selection: selection, State: workloadfence.Open, InventoryDigest: f.query.FenceInventoryDigest,
		SnapshotID: "metadata-fence", MeasuredAt: now, ReadAt: now, InstalledAt: now.Add(-time.Second)}
	digest, err := result.Digest()
	if err != nil {
		f.t.Fatal(err)
	}
	return result, f.signOutcome(f.metadataEffect, reserved, digest, now), nil
}

func (f *metadataPlanFixture) signOutcome(signer *workloadobservation.OwnerReceiptSigner,
	reserved workloadobservation.ReservedObservationStep, digest string, now time.Time,
) workloadobservation.ObservationOutcome {
	f.t.Helper()
	signed, err := signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: now})
	if err != nil {
		f.t.Fatal(err)
	}
	return workloadobservation.ObservationOutcome{Claim: reserved.Claim, ResultDigest: digest, MeasuredAt: now, Receipt: signed}
}

func (f *metadataPlanFixture) packet(step uint16, predecessors []workloadobservation.ObservationOutcome) projectionMetadataPlanRequest {
	return projectionMetadataPlanRequest{Version: projectionMetadataPacketVersion, Challenge: f.challenge, Query: f.query, OpeningStep: step,
		Openings:     workloadobservation.PlanOpeningSet{Before: f.signed.Openings[step-1], Material: f.signed.Openings[step], After: f.signed.Openings[step+1]},
		Predecessors: predecessors}
}

func (f *metadataPlanFixture) serve(packet projectionMetadataPlanRequest, want int) response {
	f.t.Helper()
	f.calls = nil
	data, err := json.Marshal(packet)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, ProjectionMetadataPath, bytes.NewReader(data))
	req.TLS = f.peer
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != want {
		f.t.Fatalf("got HTTP %d instead of %d, calls %v, body %q", rec.Code, want, f.calls, rec.Body.String())
	}
	var reply response
	if want == http.StatusOK && !decodePacket(rec.Body.Bytes(), &reply) {
		f.t.Fatal("invalid Plan response")
	}
	return reply
}

func (f *metadataPlanFixture) readback(packet projectionMetadataPlanRequest, reply response) *Readback {
	f.t.Helper()
	verified, err := f.scope.verify(time.Now(), packet)
	if err != nil {
		f.t.Fatal(err)
	}
	result, err := checkedReadback(time.Now(), verified, reply)
	if err != nil || result == nil || len(result.Outcomes) != 3 {
		f.t.Fatalf("failed to verify readback: %v", err)
	}
	return result
}
