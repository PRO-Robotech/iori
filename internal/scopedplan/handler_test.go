// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedplan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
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

const (
	planPeer        = "spiffe://site.test/guard-plan-reader"
	planCoordinator = "spiffe://site.test/guard-iori-reader"
	planOwner       = "spiffe://site.test/plan"
	effectOwner     = "spiffe://site.test/effect"
)

func TestScopedPlanRequiresExactSignedBracketAndLateEffect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*planFixture, *http.Request, *request)
		want   int
		calls  []string
	}{
		{name: "signed bracket", want: 200, calls: []string{"before", "claim", "store", "material", "after"}},
		{name: "wrong mTLS role", mutate: func(f *planFixture, r *http.Request, _ *request) {
			r.TLS = planTLSState(f.t, planCoordinator, fixtureKey(31))
		}, want: 403},
		{name: "mTLS key reused for signing", mutate: func(f *planFixture, r *http.Request, _ *request) {
			r.TLS = planTLSState(f.t, planPeer, fixtureKey(12))
		}, want: 403},
		{name: "caller OAuth header", mutate: func(_ *planFixture, r *http.Request, _ *request) {
			r.Header.Set("Authorization", "Bearer fixture")
		}, want: 403},
		{name: "valid closing opening from another window", mutate: func(f *planFixture, _ *http.Request, r *request) {
			r.Openings.After = f.open().Openings.After
		}, want: 403},
		{name: "late Effect unavailable", mutate: func(f *planFixture, _ *http.Request, _ *request) {
			f.lateError = true
		}, want: 503, calls: []string{"before", "claim", "store", "material", "after"}},
		{name: "signed late receipt with changed inventory", mutate: func(f *planFixture, _ *http.Request, _ *request) {
			f.lateInventory = planDigest("1")
		}, want: 503, calls: []string{"before", "claim", "store", "material", "after"}},
		{name: "forged late receipt", mutate: func(f *planFixture, _ *http.Request, _ *request) {
			f.forgeLate = true
		}, want: 503, calls: []string{"before", "claim", "store", "material", "after"}},
		{name: "missing row", mutate: func(f *planFixture, _ *http.Request, _ *request) {
			f.missing = true
		}, want: 200, calls: []string{"before", "claim", "store", "after"}},
		{name: "missing row with uncertain closing fence", mutate: func(f *planFixture, _ *http.Request, _ *request) {
			f.missing, f.lateError = true, true
		}, want: 503, calls: []string{"before", "claim", "store", "after"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlanFixture(t)
			packet := f.open()
			r := httptest.NewRequest(http.MethodPost, Path, nil)
			r.TLS = planTLSState(t, planPeer, fixtureKey(31))
			r.Header.Set("Content-Type", "application/json")
			if tc.mutate != nil {
				tc.mutate(f, r, &packet)
			}
			raw, err := json.Marshal(packet)
			if err != nil {
				t.Fatal(err)
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			w := httptest.NewRecorder()
			h, err := NewHandler(f.config)
			if err != nil {
				t.Fatal(err)
			}
			h.ServeHTTP(w, r)
			if w.Code != tc.want || !slices.Equal(f.calls, tc.calls) {
				t.Fatalf("status=%d, expected %d, calls=%v, expected %v", w.Code, tc.want, f.calls, tc.calls)
			}
			if tc.want != http.StatusOK {
				reply := w.Body.String()
				if strings.Contains(reply, "snapshot") || strings.Contains(reply, "receipt") || strings.Contains(reply, "native late dependency failed") {
					t.Fatal("failed bracket released private evidence or dependency details")
				}
				return
			}

			var reply response
			scope, err := newPlanScope(f.config.Key, f.config.Layout, f.config.OwnerURI, f.config.Proofs, f.config.Openings)
			if err != nil || !decodePacket(w.Body.Bytes(), &reply) {
				t.Fatal("Plan result was not a canonical reply", err)
			}
			verified, err := scope.verify(time.Now(), packet)
			if err != nil {
				t.Fatal(err)
			}
			result, err := checkedReadback(time.Now(), verified, reply)
			if f.missing {
				if err != nil || result != nil || reply.Status != missingOrMismatch || reply.Snapshot != nil || reply.Evidence != nil {
					t.Fatal("missing row released a Plan or an incomplete receipt chain")
				}
				return
			}
			if err != nil || result == nil || len(result.Outcomes) != 3 ||
				result.Plan.Scope.AssignmentGeneration != f.target.Target.Generation ||
				int64(result.Plan.Render[0].VaultKVVersion) != 9223372036854775807 || result.Plan.Render[0].DatabaseBindingDigest != planDigest("d") {
				t.Fatal("received Plan lost its exact native identity or outcomes", err)
			}
			for i, outcome := range result.Outcomes {
				if outcome.Claim.Step != uint16(i+1) {
					t.Fatal("unexpected receipt order")
				}
			}
			reply.Snapshot.ReadAt = reply.Snapshot.ReadAt.Add(time.Nanosecond)
			if stale, err := checkedReadback(time.Now(), verified, reply); err == nil || stale != nil {
				t.Fatal("signed material accepted a changed native read time")
			}
		})
	}
}

type planFixture struct {
	t                    *testing.T
	config               HandlerConfig
	req                  workloadgrant.Request
	compact              string
	metadata             workloadgrant.VerifiedSignedMetadata
	coordinator          *workloadobservation.GuardCoordinator
	openingSigner        *workloadobservation.ObservationOpeningSigner
	effectSigner         *workloadobservation.OwnerReceiptSigner
	target               *ioriv1.ControllerTarget
	calls                []string
	lateInventory        string
	lateError, forgeLate bool
	missing              bool
}

func newPlanFixture(t *testing.T) *planFixture {
	t.Helper()
	return newPlanFixtureWithLayouts(t, []workloadobservation.PlanOpeningLayout{{Before: 1, Material: 2, After: 3}})
}

func newPlanFixtureWithLayouts(t *testing.T, layouts []workloadobservation.PlanOpeningLayout) *planFixture {
	t.Helper()
	address := store.Address{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	key := workloadfence.Key{InstallationID: "install-a", OwnerID: "owner-a", TargetID: "workloads-a", Address: address}
	const cluster, component, controller = "cluster-a", "web", "controller-a"
	const generation int64 = 1<<54 + 3
	_, targetsDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	f := &planFixture{t: t, target: &ioriv1.ControllerTarget{PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: generation, Revision: proto.Int64(3),
			Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
				ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
		Current:          &ioriv1.SpecSnapshot{Revision: 3, SpecDigest: planDigest("a"), NormalizationVersion: 1},
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}}, ProtectedTargetsDigest: targetsDigest}}
	effectIdentity := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: effectOwner}
	planIdentity := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: planOwner}
	effectVerifier, err := workloadobservation.NewOwnerReceiptVerifier(effectIdentity, "effect-key", fixtureKey(11).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	planVerifier, err := workloadobservation.NewOwnerReceiptVerifier(planIdentity, "plan-key", fixtureKey(12).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	steps := make([]workloadobservation.ObservationStep, len(layouts)*3)
	for _, layout := range layouts {
		steps[layout.Before-1] = workloadobservation.ObservationStep{Verifier: effectVerifier}
		steps[layout.Material-1] = workloadobservation.ObservationStep{Verifier: planVerifier, Predecessors: []uint16{layout.Before}}
		steps[layout.After-1] = workloadobservation.ObservationStep{Verifier: effectVerifier, Predecessors: []uint16{layout.Material}}
	}
	graph, err := workloadobservation.NewObservationGraph(key.InstallationID, planCoordinator, steps)
	if err != nil {
		t.Fatal(err)
	}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/opening-issuer",
		KeyID: "opening-key", Authority: f.Authority(), Scope: workloadobservation.ObservationOpeningScopePin{
			Address: address, ClusterID: cluster, ControllerID: controller, WorkloadTargetID: key.TargetID, ComponentID: component,
		}}
	f.openingSigner, err = workloadobservation.NewObservationOpeningSigner(trust, fixtureKey(13))
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewObservationOpeningVerifier(trust, fixtureKey(13).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	f.effectSigner, err = workloadobservation.NewOwnerReceiptSigner(effectIdentity, "effect-key", fixtureKey(11))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := workloadobservation.NewOwnerReceiptSigner(planIdentity, "plan-key", fixtureKey(12))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := vaultkv.Endpoint{Origin: "https://vault.test", Namespace: "site-a", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth}
	proofConfig := workloadgrant.Config{InstallationID: key.InstallationID, ClusterID: cluster, ProfileID: "profile-a",
		ProfileDigest: planDigest("b"), Audience: "https://guard.test", OAuthIssuer: "https://kaname.test",
		VaultAudience: endpoint.Origin, Endpoint: endpoint}
	signing := vaultgrant.SigningKey{Issuer: "https://delivery.test", KeyID: "delivery-key", Key: fixtureKey(14)}
	proofSigner, err := workloadgrant.NewSigner(proofConfig, signing)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := workloadgrant.NewVerifier(proofConfig, vaultgrant.RoleKey{Issuer: signing.Issuer, KeyID: signing.KeyID,
		Key: signing.Key.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	f.req = workloadgrant.Request{AttemptID: uuid.NewString(), StartedAt: now, Deadline: now.Add(vaultkv.MaxOperationTime),
		Endpoint: endpoint, Reference: workloaddelivery.Reference{Path: "kv/data/db/example", Version: "9223372036854775807"}, Keys: []string{"url"}, DatabaseBindingDigests: []string{planDigest("d")},
		Approval: workloadgrant.Approval{
			Scope: workloaddelivery.Scope{InstallationID: key.InstallationID, ClusterID: cluster, AccountID: address.AccountID,
				ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
				ComponentID: component, NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(), ProfileID: proofConfig.ProfileID,
				ProfileDigest: proofConfig.ProfileDigest, LaunchPlanDigest: planDigest("c"),
				VaultNamespace: endpoint.Namespace, AssignmentGeneration: "18014398509481987", Revision: "3"},
			Query: workloadgrant.ApprovalQuery{PodName: "pod-a", PodUID: uuid.NewString(), ProfileID: proofConfig.ProfileID,
				LaunchPlanDigest: planDigest("c"), MaterialDigest: planDigest("d")},
			AuditID: uuid.NewString(), PodOwnerUID: uuid.NewString(), RootControllerUID: uuid.NewString(),
			FenceTargetID: key.TargetID, ProtectedTargetsDigest: targetsDigest, FenceInventoryDigest: planDigest("e"),
			ACLDigest: planDigest("f"), Projection: vaultgrant.AppliedProjection{Revision: "2", Digest: planDigest("0")},
			ProfileTokenAudience: "https://profiles.test/profile-a", VaultAudience: proofConfig.VaultAudience,
			ServiceAccountID: "workload-a", ClientID: "federation-a",
		},
		Token: vaultgrant.ProtectedToken{Issuer: proofConfig.OAuthIssuer, Audience: proofConfig.VaultAudience, Digest: sha256.Sum256([]byte("fixture")),
			Actor: access.Actor{AccountID: address.AccountID, ClientID: "federation-a", SubjectID: "service_account:workload-a", ExpiresAt: now.Add(time.Minute)}},
	}
	f.compact, err = proofSigner.Sign(now, f.req)
	if err != nil {
		t.Fatal(err)
	}
	f.metadata, err = proofs.VerifySignedMetadata(now, f.compact)
	if err != nil {
		t.Fatal(err)
	}
	layout := layouts[0]
	local, err := newPlanScope(key, layout, planOwner, proofs, openings)
	if err != nil {
		t.Fatal(err)
	}
	f.config = HandlerConfig{Key: key, Layout: layout, OwnerURI: planOwner, CallerURI: planPeer, Proofs: proofs, Openings: openings,
		Signer: signer, Effect: f, Claims: planClaimClient{f}, Plans: f, Timeout: vaultkv.MaxOperationTime,
		Material: func(_ context.Context, _ *effectreadback.WorkloadPlan) (bool, error) {
			f.calls = append(f.calls, "material")
			return true, nil
		}}
	f.coordinator, err = workloadobservation.NewGuardCoordinator(workloadobservation.GuardCoordinatorConfig{
		Key: key, ClusterID: cluster, ControllerID: controller, ComponentID: component, Endpoint: endpoint, Slots: 1,
		Targets: f, Journal: f, Graph: graph,
		Selectors: func(t workloadobservation.ObservationTarget, r workloadobservation.GuardReadScope) ([]string, error) {
			selectors := make([]string, len(steps))
			for _, layout := range layouts {
				phase := local
				phase.layout = layout
				group, err := phase.selectors(t, r)
				if err != nil {
					return nil, err
				}
				selectors[layout.Before-1], selectors[layout.Material-1], selectors[layout.After-1] = group[0], group[1], group[2]
			}
			return selectors, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *planFixture) open() request {
	f.t.Helper()
	opened, err := f.coordinator.BeginSigned(f.t.Context(), f.metadata, f.openingSigner)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.packet(opened, f.config.Layout)
}

func (f *planFixture) packet(opened workloadobservation.GuardOpenings, layout workloadobservation.PlanOpeningLayout) request {
	return request{Version: packetVersion, Proof: f.compact, Openings: workloadobservation.PlanOpeningSet{
		Before: opened.Openings[layout.Before-1], Material: opened.Openings[layout.Material-1], After: opened.Openings[layout.After-1],
	}}
}

func (f *planFixture) BoundController() (string, string) {
	return "controller-a", f.config.Key.Address.AccountID
}

func (f *planFixture) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return f.target, nil
}

func (*planFixture) Authority() [32]byte { return [32]byte{1} }

func (*planFixture) ReadEpoch(context.Context) (walauthority.ObservationEpoch, error) {
	return walauthority.ObservationEpoch{}, nil
}

func (f *planFixture) BeginAny(_ context.Context, openings []walauthority.ObservationOpening,
	_ walauthority.ObservationEpoch,
) (walauthority.ObservationWindow, error) {
	return walauthority.ObservationWindow{ObservationOpening: openings[0], ID: uuid.New(), Authority: f.Authority(),
		AdmissionRevision: 1, LeaseID: 1}, nil
}

func (*planFixture) Claim(_ context.Context, _ walauthority.ObservationWindow, step uint16, binding [32]byte,
	_ []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	return walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}, nil
}

func (*planFixture) CheckObservationEpoch(context.Context, walauthority.ObservationWindow) error {
	return errors.New("fixture does not seal an observation")
}

func (*planFixture) SealOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim, [32]byte) error {
	return errors.New("fixture does not seal an observation")
}

func (*planFixture) SealConfirmedOnce(context.Context, walauthority.ObservationWindow, []walauthority.ObservationClaim,
	[32]byte, []uint16,
) error {
	return errors.New("fixture does not seal an observation")
}

type planClaimClient struct{ fixture *planFixture }

func (c planClaimClient) Claim(ctx context.Context, signed string, step uint16, digest string,
	predecessors []workloadobservation.ObservationOutcome,
) (string, error) {
	f := c.fixture
	f.calls = append(f.calls, "claim")
	if step != f.config.Layout.Material || len(predecessors) != 1 || predecessors[0].Claim.Step != f.config.Layout.Before {
		f.t.Fatal("Plan reservation received a different causal edge")
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptPlanRole, Identity: planOwner}
	opening, err := f.config.Openings.Verify(time.Now(), signed, owner, step, digest)
	if err != nil {
		return "", err
	}
	_, reservation, err := f.openingSigner.ClaimAndSign(ctx, f, time.Now(), opening, predecessors)
	return reservation, err
}

func (f *planFixture) Read(ctx context.Context, signed string, target workloadobservation.ObservationTarget, step uint16,
	predecessors []workloadobservation.ObservationOutcome,
) (scopedeffect.Result, workloadobservation.ObservationOutcome, error) {
	inventory := f.req.Approval.FenceInventoryDigest
	switch step {
	case f.config.Layout.Before:
		f.calls = append(f.calls, "before")
		if len(predecessors) != 0 {
			f.t.Fatal("before Effect inherited a predecessor")
		}
	case f.config.Layout.After:
		f.calls = append(f.calls, "after")
		if len(predecessors) != 1 || predecessors[0].Claim.Step != f.config.Layout.Material {
			f.t.Fatal("after Effect did not receive exactly the Plan outcome")
		}
		if f.lateError {
			return scopedeffect.Result{}, workloadobservation.ObservationOutcome{}, errors.New("native late dependency failed")
		}
		if f.lateInventory != "" {
			inventory = f.lateInventory
		}
	default:
		f.t.Fatal("unexpected Effect step")
	}
	selection, err := scopedeffect.SelectionFor(f.config.Key, target)
	if err != nil {
		f.t.Fatal(err)
	}
	selector, err := selection.Digest()
	if err != nil {
		f.t.Fatal(err)
	}
	owner := workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptEffectRole, Identity: effectOwner}
	opening, err := f.config.Openings.Verify(time.Now(), signed, owner, step, selector)
	if err != nil {
		f.t.Fatal(err)
	}
	reserved, err := opening.Claim(ctx, f, time.Now(), predecessors)
	if err != nil {
		f.t.Fatal(err)
	}
	now := time.Now().UTC()
	result := scopedeffect.Result{Selection: selection, State: workloadfence.Open, InventoryDigest: inventory,
		SnapshotID: "physical-fence", MeasuredAt: now, ReadAt: now, InstalledAt: now.Add(-time.Minute)}
	digest, err := result.Digest()
	if err != nil {
		f.t.Fatal(err)
	}
	receipt, err := f.effectSigner.Sign(now, workloadobservation.OwnerReceipt{Slot: reserved.Slot, ResultDigest: digest, MeasuredAt: now})
	if err != nil {
		f.t.Fatal(err)
	}
	if step == f.config.Layout.After && f.forgeLate {
		receipt += "x"
	}
	return result, workloadobservation.ObservationOutcome{Claim: reserved.Claim, ResultDigest: digest, MeasuredAt: now, Receipt: receipt}, nil
}

func (*planFixture) PutApprovedWorkloadPlan(context.Context, effectreadback.ApprovedWorkloadPlan) (effectreadback.ApprovedWorkloadPlan, error) {
	return effectreadback.ApprovedWorkloadPlan{}, errors.New("fixture is read-only")
}

func (f *planFixture) FindApprovedWorkloadPlan(_ context.Context, query effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	f.calls = append(f.calls, "store")
	if f.missing {
		return nil, nil
	}
	approval := f.req.Approval
	if query.InstallationID != f.config.Key.InstallationID || query.Scope.Address != f.config.Key.Address ||
		query.Scope.AssignmentGeneration != f.target.Target.Generation || query.Scope.SpecRevision != f.target.Target.GetRevision() ||
		query.Scope.ProtectedTargetsDigest != approval.ProtectedTargetsDigest ||
		query.Target != (store.FenceTarget{Kind: "workloads", TargetID: f.config.Key.TargetID}) ||
		query.ComponentID != approval.Scope.ComponentID || query.ProfileID != approval.Scope.ProfileID {
		f.t.Fatal("Plan store received the wrong scope")
	}
	raw, err := json.Marshal(map[string]any{
		"profileId": approval.Scope.ProfileID, "clusterId": approval.Scope.ClusterID,
		"namespaceUid": approval.Scope.NamespaceUID, "serviceAccountUid": approval.Scope.ServiceAccountUID,
		"vaultAuthMount": "", "vaultRole": "", "vaultAudience": approval.VaultAudience,
		"aclDigest": approval.ACLDigest, "launchPlanDigest": approval.Scope.LaunchPlanDigest, "profileDigest": approval.Scope.ProfileDigest,
		"bindings": []map[string]string{{"kind": "database", "id": "example", "version": "v1", "slot": "DATABASE_URL"}},
		"render": []map[string]string{{"slot": "DATABASE_URL", "envName": "DATABASE_URL", "vaultDataPath": f.req.Reference.Path,
			"vaultKvVersion": f.req.Reference.Version, "databaseBindingDigest": planDigest("d"), "key": "url", "fileName": "database-url"}},
		"directDelivery": effectreadback.DirectDeliveryPlan{ConfigMap: "delivery-material", MaterialDigest: approval.Query.MaterialDigest,
			SubjectTokenAudience: approval.ProfileTokenAudience, FederationTokenAudience: f.req.Token.Issuer},
	})
	if err != nil {
		return nil, err
	}
	row := &effectreadback.ApprovedWorkloadPlan{Selection: query, Data: raw, ApprovedAt: f.req.StartedAt.Add(-time.Second), ReadAt: time.Now().UTC()}
	row.Data, err = effectreadback.CanonicalApprovedWorkloadPlan(*row)
	return row, err
}

func planDigest(letter string) string { return "sha256:" + strings.Repeat(letter, 64) }

func fixtureKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func planTLSState(t *testing.T, peer string, key ed25519.PrivateKey) *tls.ConnectionState {
	t.Helper()
	uri, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caKey := fixtureKey(30)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "plan fixture CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{uri}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err = x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(raw)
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
