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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestProjectionMetadataLifecycleClientVerifiesAndCarriesExactWindow(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	query := f.request.Query
	identity := workloadobservation.ProjectionMetadataIdentity{PeerURI: f.profile.PeerURI, PeerKeySHA256: f.slot.PeerKeySHA256,
		SubjectID: f.profile.SubjectID, ClientID: f.profile.ClientID, AccountID: f.profile.AccountID}
	var signers [3]*workloadobservation.OwnerReceiptSigner
	var verifiers [3]*workloadobservation.OwnerReceiptVerifier
	for i, step := range []uint16{1, 2, 4} {
		owner, ok := f.slot.Openings.ProjectionMetadataStepOwner(step)
		if !ok {
			t.Fatal("fixture lacks owner")
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(81 + i)}, ed25519.SeedSize))
		var err error
		signers[i], err = workloadobservation.NewProjectionMetadataOwnerReceiptSigner(owner, "receipt-key", key)
		if err != nil {
			t.Fatal(err)
		}
		verifiers[i] = projectionMetadataTestReceiptVerifier(t, owner.Role, owner.Identity, byte(81+i))
	}
	projection, _ := f.slot.Openings.ProjectionMetadataStepOwner(4)
	graph, err := workloadobservation.NewProjectionMetadataObservationGraph(f.slot.InstallationID, projection.Identity,
		verifiers[0], verifiers[1], verifiers[2])
	if err != nil {
		t.Fatal(err)
	}

	var requests, credentials atomic.Int32
	var mu sync.Mutex
	var initial ProjectionMetadataBeginRequest
	var verified workloadobservation.VerifiedProjectionMetadataOpenings
	var signed workloadobservation.ProjectionMetadataOpenings
	var reservation string
	var outcomes [projectionMetadataSteps]workloadobservation.ObservationOutcome
	var requestDigest string
	var absent projectionMetadataAbsentReply
	journal := projectionMetadataClientTestJournal{}
	applied := workloadobservation.ProjectionMetadataAppliedACL{Revision: "5", Digest: projectionMetadataTestDigest("7")}
	observe := func(ctx context.Context, step uint16, signer *workloadobservation.OwnerReceiptSigner) error {
		open, _ := verified.Step(step)
		var predecessors []workloadobservation.ObservationOutcome
		if step > 1 {
			predecessors = outcomes[step-2 : step-1]
		}
		reserved, err := open.Claim(ctx, journal, time.Now(), predecessors)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		result := projectionMetadataTestDigest("3")
		receipt, err := signer.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, MeasuredAt: now, ResultDigest: result})
		outcomes[step-1] = workloadobservation.ObservationOutcome{Claim: reserved.Claim, MeasuredAt: now, ResultDigest: result, Receipt: receipt}
		return err
	}
	srv := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		sequence := requests.Add(1)
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
			r.Header.Get("Authorization") != fmt.Sprintf("Bearer fresh-projection.%d", sequence) {
			t.Error("lifecycle call did not use dedicated h2 mTLS and its fresh private bearer")
		}
		reply := func(packet any, err error) {
			raw, marshalErr := json.Marshal(packet)
			if err != nil || marshalErr != nil {
				t.Errorf("signed lifecycle test packet: %v, %v", err, marshalErr)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		}
		fail := func(message string) {
			t.Error(message)
			w.WriteHeader(http.StatusBadRequest)
		}
		switch r.URL.Path {
		case ProjectionMetadataBeginPath:
			switch sequence {
			case 5:
				// A valid signed response from the prior request must still fail.
				reply(signed, nil)
				return
			case 7:
				reply(absent, nil)
				return
			case 8:
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if json.NewDecoder(r.Body).Decode(&initial) != nil || initial.Slot != f.slot.ID || initial.Query != query {
				fail("Begin changed the canonical query or installed slot")
				return
			}
			var err error
			requestDigest, err = workloadobservation.ProjectionMetadataRequestDigest(identity, initial.Slot, initial.RequestID, query)
			if err != nil {
				fail("Begin omitted the request challenge")
				return
			}
			if sequence == 6 {
				absent = projectionMetadataAbsentReply{Version: initial.Version, Status: projectionMetadataAbsent, RequestDigest: requestDigest}
				reply(absent, nil)
				return
			}
			scope, _ := query.TargetScope()
			target := workloadobservation.ObservationTarget{Scope: scope, ClusterID: query.Scope.ClusterID,
				ControllerID: f.slot.Target.ControllerID, ComponentID: query.Scope.ComponentID, WorkloadTargetID: query.FenceTargetID,
				ProfileID: query.Scope.ProfileID, ProfileDigest: query.Scope.ProfileDigest,
				SpecDigest: projectionMetadataTestDigest("4"), TrustedBuildDigest: projectionMetadataTestDigest("5"), NormalizationVersion: 1}
			now := time.Now().UTC().Truncate(time.Millisecond)
			proof := workloadobservation.ProjectionMetadataProofDigest(requestDigest)
			aclSelector, _ := workloadobservation.ProjectionMetadataACLSelector(target, requestDigest)
			selectors := []string{projectionMetadataTestDigest("1"), projectionMetadataTestDigest("2"), projectionMetadataTestDigest("3"),
				aclSelector, projectionMetadataTestDigest("5"), projectionMetadataTestDigest("6"), projectionMetadataTestDigest("7")}
			partition := sha256.Sum256([]byte(strings.Join([]string{"iori-guard-quota/v1", query.Scope.InstallationID,
				query.Scope.AccountID, query.Scope.ProjectID, "service_account:" + target.ControllerID}, "\x00")))
			prepared, err := graph.Prepare(now, workloadobservation.ObservationScope{Target: target, RequestDigest: requestDigest,
				ProofDigest: proof, OpenedAt: now, Deadline: initial.Deadline}, partition, 0, selectors)
			if err != nil {
				reply(nil, err)
				return
			}
			bound, err := prepared.BindAuthenticatedWindow(now, walauthority.ObservationWindow{ObservationOpening: prepared.JournalOpening(),
				ID: uuid.New(), Authority: [32]byte{1}, AdmissionRevision: 1, LeaseID: 1})
			if err == nil {
				signed, err = f.slot.Signer.SignProjectionMetadataOpenings(now, bound)
			}
			if err == nil {
				verified, err = f.slot.Openings.VerifyProjectionMetadataOpenings(now, signed, requestDigest, proof)
			}
			for i, role := range []int{0, 1, 0} {
				if err == nil {
					err = observe(r.Context(), uint16(i+1), signers[role])
				}
			}
			reply(signed, err)
		case ProjectionMetadataClaimPath:
			var packet ObservationClaimRequest
			if json.NewDecoder(r.Body).Decode(&packet) != nil || packet.Slot != initial.Slot || packet.Step != 4 ||
				packet.Opening != signed.Openings[3] || len(packet.Predecessors) != 1 || packet.Predecessors[0] != outcomes[2] {
				fail("Claim lost the exact first bracket predecessor")
				return
			}
			open, _ := verified.Step(4)
			if packet.Selector != open.SelectorDigest() {
				fail("Claim changed the ACL selector")
				return
			}
			_, compact, err := f.slot.Signer.ClaimAndSignProjectionMetadata(r.Context(), journal, time.Now(), open, packet.Predecessors)
			reservation = compact
			reply(ObservationClaimReply{Reservation: compact}, err)
		case ProjectionMetadataAdvancePath:
			var packet ProjectionMetadataAdvanceRequest
			open, _ := verified.Step(4)
			if json.NewDecoder(r.Body).Decode(&packet) != nil || packet.ProjectionMetadataLifecycleRequest != initial.ProjectionMetadataLifecycleRequest ||
				packet.Opening != signed.Openings[3] || packet.Selector != open.SelectorDigest() || packet.Reservation != reservation ||
				packet.Applied != applied || !matchesProjectionMetadataApplied(requestDigest, applied, packet.Outcome) ||
				open.VerifyOutcome(time.Now(), packet.Outcome) != nil {
				fail("Advance changed the exact signed ACL observation")
				return
			}
			outcomes[3] = packet.Outcome
			for i, role := range []int{0, 1, 0} {
				if err := observe(r.Context(), uint16(5+i), signers[role]); err != nil {
					t.Errorf("second bracket outcome: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case ProjectionMetadataSealPath:
			var packet ProjectionMetadataSealRequest
			if json.NewDecoder(r.Body).Decode(&packet) != nil || packet.ProjectionMetadataLifecycleRequest != initial.ProjectionMetadataLifecycleRequest ||
				packet.CloseHandle != signed.CloseHandle || packet.Applied != applied ||
				verified.VerifyOutcomes(time.Now(), packet.Outcomes) != nil {
				fail("Seal changed the request, applied ACL or outcome chain")
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			fail("unexpected private route")
		}
	})

	serverURI, _ := url.Parse("spiffe://site.test/iori-private")
	roots := x509.NewCertPool()
	roots.AddCert(f.ca.Leaf)
	server := httptest.NewUnstartedServer(srv)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{issueCertificate(t, 75, &f.ca, x509.ExtKeyUsageServerAuth, serverURI)},
		ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	config := ProjectionMetadataLifecycleClientConfig{Transport: ownerhttp.Config{Origin: strings.Replace(server.URL, "127.0.0.1", "localhost", 1), PeerURI: serverURI.String(),
		RootCAs: roots, ClientCertificate: f.peer, Timeout: 3 * time.Second}, Slot: f.slot.ID, Identity: identity,
		Openings: f.slot.Openings, ReceiptSigner: signers[2], Token: func(context.Context) (string, error) {
			return fmt.Sprintf("fresh-projection.%d", credentials.Add(1)), nil
		}}
	wrong := config
	wrong.Identity.PeerKeySHA256[0] ^= 1
	if _, err := NewProjectionMetadataLifecycleClient(wrong); err != ownerhttp.ErrInvalidConfig {
		t.Fatalf("accepted a foreign client certificate pin: %v", err)
	}
	client, err := NewProjectionMetadataLifecycleClient(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	window, err := client.Begin(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	parentDeadline, _ := ctx.Deadline()
	if window.Deadline().After(parentDeadline) {
		t.Fatal("Begin extended the caller deadline")
	}
	challenge, detached := window.PlanOpenings()
	detached.Openings[3] = "tampered"
	mu.Lock()
	first, prior := initial.RequestID, outcomes[2]
	mu.Unlock()
	if challenge != first {
		t.Fatal("Plan lost the authenticated challenge")
	}
	forged := prior
	forged.ResultDigest = projectionMetadataTestDigest("0")
	if _, err := window.ClaimACL(ctx, forged); err == nil {
		t.Fatal("unsigned predecessor reached Claim")
	}
	claim, err := window.ClaimACL(ctx, prior)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := claim.Advance(ctx, applied)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	expected, chain := outcomes[3], outcomes
	mu.Unlock()
	if outcome != expected {
		t.Fatal("Advance returned a different ACL predecessor")
	}
	changed := applied
	changed.Revision = "6"
	if err := window.Seal(ctx, changed, chain[:]); err == nil {
		t.Fatal("Seal accepted a different applied ACL revision")
	}
	if err := window.Seal(ctx, applied, chain[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Begin(ctx, query); err != ownerhttp.ErrInvalidResponse {
		t.Fatalf("Begin accepted an opening from a prior challenge: %v", err)
	}
	if window, err := client.Begin(ctx, query); window != nil || err != workloadobservation.ErrProjectionMetadataAbsent {
		t.Fatalf("Begin did not return the authenticated absence: %v", err)
	}
	if window, err := client.Begin(ctx, query); window != nil || err != ownerhttp.ErrInvalidResponse {
		t.Fatalf("Begin accepted an absence from a prior challenge: %v", err)
	}
	if window, err := client.Begin(ctx, query); window != nil || err != ownerhttp.ErrUnavailable {
		t.Fatalf("Begin treated a generic HTTP failure as verified absence: %v", err)
	}
	if requests.Load() != 8 || credentials.Load() != 8 {
		t.Fatalf("requests=%d, fresh credential reads=%d", requests.Load(), credentials.Load())
	}
}

// The client test exercises real signatures and transport. Journal arbitration
// is covered separately by the coordinator and Etcd tests.
type projectionMetadataClientTestJournal struct{}

func (projectionMetadataClientTestJournal) Claim(_ context.Context, _ walauthority.ObservationWindow, step uint16, binding [32]byte,
	_ []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}, nil
}

func (j projectionMetadataClientTestJournal) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [32]byte, before []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return j.Claim(ctx, window, step, binding, before)
}

func (j projectionMetadataClientTestJournal) ClaimAfterAcceptedObservationResult(ctx context.Context, window walauthority.ObservationWindow,
	step uint16, binding [32]byte, before walauthority.ObservationClaim, _ [32]byte,
) (walauthority.ObservationClaim, error) {
	return j.Claim(ctx, window, step, binding, []walauthority.ObservationClaim{before})
}

func (projectionMetadataClientTestJournal) SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [32]byte) error {
	return nil
}
