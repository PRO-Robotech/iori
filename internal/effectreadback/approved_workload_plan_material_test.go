// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestApprovedPlanOwnerRejectsUnverifiedDirectMaterial(t *testing.T) {
	for _, tc := range []struct {
		name            string
		status          int
		readResult      string
		publishSequence []string
		readSequence    []string
		configure       bool
		legacy          bool
		match           bool
		err             error
		movingFence     bool
	}{
		{
			name: "material mismatch", status: http.StatusUnprocessableEntity, readResult: statusevidence.MissingOrMismatch,
			configure: true, publishSequence: []string{"fence", "material", "fence"}, readSequence: []string{"fence", "find", "material", "fence"},
		},
		{
			name: "unavailable reader", status: http.StatusServiceUnavailable, readResult: statusevidence.Unavailable,
			configure: true, err: errors.New("private backend detail"), publishSequence: []string{"fence", "material"},
			readSequence: []string{"fence", "find", "material"},
		},
		{
			name: "no installed reader", status: http.StatusServiceUnavailable, readResult: statusevidence.Unavailable,
			publishSequence: []string{"fence"}, readSequence: []string{"fence", "find"},
		},
		{
			name: "legacy plan on a direct target", status: http.StatusUnprocessableEntity, readResult: statusevidence.MissingOrMismatch,
			configure: true, legacy: true, publishSequence: []string{"fence"}, readSequence: []string{"fence", "find", "fence"},
		},
		{
			name: "fence moves during verification", status: http.StatusServiceUnavailable, readResult: statusevidence.Unavailable,
			configure: true, match: true, movingFence: true, publishSequence: []string{"fence", "material", "fence"},
			readSequence: []string{"fence", "find", "material", "fence"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verifier WorkloadProfileVerifier
			if tc.configure {
				verifier = func(context.Context, *WorkloadPlan) (bool, error) { return tc.match, tc.err }
			}
			fixture := newMaterialOwnerFixture(t, !tc.legacy, verifier)
			if tc.movingFence {
				fixture.moveFenceAfter = "material"
			}
			fixture.publish(t, tc.status, tc.publishSequence...)
			if fixture.store.plan != nil {
				t.Fatal("rejected publication wrote a plan")
			}
			// A row already sealed by an older owner must pass the same live check.
			fixture.store.plan = &fixture.record
			result := fixture.read(t, tc.readSequence...)
			if result.Result != tc.readResult || result.Value != nil {
				t.Fatalf("rejected material produced an authoritative plan: result=%s value=%v", result.Result, result.Value != nil)
			}
		})
	}
}

func TestApprovedPlanOwnerDirectRetryAndLegacyReadback(t *testing.T) {
	for _, tc := range []struct {
		name            string
		direct          bool
		publishSequence []string
		readSequence    []string
	}{
		{"direct", true, []string{"fence", "material", "fence", "put", "fence"}, []string{"fence", "find", "material", "fence"}},
		{"legacy", false, []string{"fence", "put", "fence"}, []string{"fence", "find", "fence"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verify WorkloadProfileVerifier
			if tc.direct {
				verify = func(context.Context, *WorkloadPlan) (bool, error) { return true, nil }
			}
			fixture := newMaterialOwnerFixture(t, tc.direct, verify)
			firstStatus := http.StatusNoContent
			if tc.direct {
				fixture.moveFenceAfter = "put"
				firstStatus = http.StatusServiceUnavailable
			}
			fixture.publish(t, firstStatus, tc.publishSequence...)
			fixture.moveFenceAfter = ""
			first := fixture.read(t, tc.readSequence...)
			if first.Result != statusevidence.Confirmed || first.Value == nil || !bytes.Equal(first.Value.Data, fixture.record.Data) {
				t.Fatal("valid material changed the canonical approved plan")
			}
			fixture.publish(t, http.StatusNoContent, tc.publishSequence...)
			next := fixture.read(t, tc.readSequence...)
			if next.Result != statusevidence.Confirmed || next.Value == nil || !bytes.Equal(next.Value.Data, first.Value.Data) ||
				next.Value.SnapshotID != first.Value.SnapshotID || !next.Value.MeasuredAt.Equal(first.Value.MeasuredAt.Time) ||
				!next.Value.ReadAt.After(first.Value.ReadAt.Time) {
				t.Fatal("an exact retry changed the immutable approval or failed to refresh the read time")
			}
		})
	}
}

func TestApprovedPlanOwnerSharesLeadingFenceForProfile(t *testing.T) {
	fixture := newMaterialOwnerFixture(t, true, func(context.Context, *WorkloadPlan) (bool, error) { return true, nil })
	fixture.store.plan = &fixture.record
	selection := fixture.record.Selection
	scope, err := newWireScope(selection.InstallationID, selection.Scope)
	if err != nil {
		t.Fatal(err)
	}
	packet := workloadReadRequest{Version: 1, Scope: scope, RequestID: "profile-read", Items: []workloadReadItem{
		{ItemID: profileFenceItemID, Kind: "fence", Target: selection.Target, Selector: json.RawMessage(`{}`)},
		{ItemID: profilePlanItemID, Kind: workloadPlanKind, Target: selection.Target,
			Selector: workloadTestBodyJSON(t, workloadPlanSelector{ComponentID: selection.ComponentID, ProfileID: selection.ProfileID})},
	}}
	read := func() []wireResult {
		t.Helper()
		response := callMaterialPlanOwner(t, fixture.reader, workloadReadbackPath, workloadTestCaller, packet)
		var body wireResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
			body.Scope != scope || body.RequestID != packet.RequestID || len(body.Results) != 2 {
			t.Fatalf("paired read response: %d %q", response.Code, response.Body.String())
		}
		for index, row := range body.Results {
			if item := packet.Items[index]; row.ItemID != item.ItemID || row.Kind != item.Kind || row.Target != item.Target {
				t.Fatalf("unexpected result scope: %+v", row)
			}
		}
		return body.Results
	}
	if rows := read(); rows[0].Result != statusevidence.Confirmed || rows[1].Result != statusevidence.Confirmed ||
		rows[0].Value == nil || rows[1].Value == nil || !bytes.Equal(rows[1].Value.Data, fixture.record.Data) {
		t.Fatalf("expected the exact fence and plan, got %+v", rows)
	}
	fixture.checkEvents(t, []string{"fence", "find", "material", "fence"})
	fixture.moveFenceAfter = "material"
	if rows := read(); rows[0].Result != statusevidence.Confirmed || rows[1].Result != statusevidence.Unavailable || rows[1].Value != nil {
		t.Fatalf("changed fence confirmed the plan: %+v", rows)
	}
	fixture.checkEvents(t, []string{"fence", "find", "material", "fence"})
	fixture.moveFenceAfter = ""
	packet.Items[0].ItemID, packet.Items[1].ItemID = "fence", "plan"
	if rows := read(); rows[1].Result != statusevidence.Confirmed {
		t.Fatalf("unpaired request lost the plan: %+v", rows)
	}
	fixture.checkEvents(t, []string{"fence", "fence", "find", "material", "fence"})
}

func TestReadFencedApprovedWorkloadPlan(t *testing.T) {
	for _, tc := range []struct {
		name           string
		absent         bool
		match          bool
		materialError  bool
		omitClosing    bool
		moveFence      bool
		wantPlan       bool
		wantError      error
		wantEvents     []string
	}{
		{name: "matching material", match: true, wantPlan: true, wantEvents: []string{"before", "find", "material", "after"}},
		{name: "confirmed absence", absent: true, wantEvents: []string{"before", "find", "after"}},
		{name: "material mismatch", wantEvents: []string{"before", "find", "material", "after"}},
		{name: "material unavailable", materialError: true, wantError: errOwnerUnavailable, wantEvents: []string{"before", "find", "material"}},
		{name: "closing fence disagrees after material mismatch", moveFence: true, wantError: errOwnerUnavailable, wantEvents: []string{"before", "find", "material", "after"}},
		{name: "missing closing reader", omitClosing: true, wantError: errOwnerConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newMaterialOwnerFixture(t, true, nil)
			expected := fixture.record.Selection
			selection := expected
			selection.ProfileID = "" // The native store resolves the current profile.
			query := selection.fenceQuery()
			wantObservation := WorkloadPlanMaterialObservation{Selection: selection}
			if !tc.absent {
				fixture.store.plan = &fixture.record
				value := approvedPlanValue(fixture.record, selection)
				if value == nil {
					t.Fatal("invalid native plan fixture")
				}
				wantObservation = WorkloadPlanMaterialObservation{
					Selection: expected, SnapshotID: value.SnapshotID, ReadAt: fixture.record.ReadAt.Add(time.Millisecond), Matches: tc.match,
				}
			}

			before := func(_ context.Context, got WorkloadFenceQuery) (WorkloadFenceObservation, error) {
				fixture.events = append(fixture.events, "before")
				if got != query {
					t.Fatalf("opening fence checked a different query: %+v", got)
				}
				return WorkloadFenceObservation{InventoryDigest: testPlanDigest}, nil
			}
			verify := func(_ context.Context, plan *WorkloadPlan) (bool, error) {
				fixture.events = append(fixture.events, "material")
				if plan.Scope != expected.Scope || plan.ProfileID != expected.ProfileID ||
					plan.SnapshotID != wantObservation.SnapshotID || plan.DirectDelivery == nil {
					t.Fatal("material verifier did not get the exact approved plan")
				}
				if tc.materialError {
					return false, errors.New("material authority unavailable")
				}
				return tc.match, nil
			}
			after := func(_ context.Context, got WorkloadFenceQuery, observation WorkloadPlanMaterialObservation) (WorkloadFenceObservation, error) {
				fixture.events = append(fixture.events, "after")
				if got != query || observation != wantObservation {
					t.Fatalf("closing fence received a different query or material observation: %+v, %+v", got, observation)
				}
				digest := testPlanDigest
				if tc.moveFence {
					digest = payloadTestApply
				}
				return WorkloadFenceObservation{InventoryDigest: digest}, nil
			}
			if tc.omitClosing {
				after = nil
			}

			readback, err := ReadFencedApprovedWorkloadPlan(t.Context(), selection, fixture.store, verify, before, after)
			if !errors.Is(err, tc.wantError) || (readback != nil) != tc.wantPlan {
				t.Fatalf("unexpected plan readback: present=%t, error=%v", readback != nil, err)
			}
			fixture.checkEvents(t, tc.wantEvents)
			if tc.wantPlan {
				plan, err := readback.Plan()
				if err != nil || plan.SnapshotID != wantObservation.SnapshotID || plan.ProfileID != expected.ProfileID {
					t.Fatalf("checked readback changed the approved plan: %v", err)
				}
			}
		})
	}
}

type materialOwnerFixture struct {
	record                 ApprovedWorkloadPlan
	store                  *materialPlanTestStore
	events                 []string
	moveFenceAfter         string
	reader, publishHandler http.Handler
}

func newMaterialOwnerFixture(t *testing.T, direct bool, verify WorkloadProfileVerifier) *materialOwnerFixture {
	t.Helper()
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	data := profileOwnerTestPlan(selection.ProfileID)
	if direct {
		data.VaultAuthMount, data.VaultRole = "", ""
		data.DirectDelivery = &DirectDeliveryPlan{
			ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
		}
		data.Render[0].VaultKVVersion = 9223372036854775807
	}
	approvedAt := time.Now().UTC()
	fixture := &materialOwnerFixture{
		record: ApprovedWorkloadPlan{Selection: selection, Data: workloadTestBodyJSON(t, data), ApprovedAt: approvedAt, ReadAt: approvedAt},
	}
	fixture.store = &materialPlanTestStore{events: &fixture.events, clock: approvedAt}
	access := []WorkloadOwnerScope{{AccountID: query.Scope.Address.AccountID, ProjectID: query.Scope.Address.ProjectID,
		TargetIDs: []string{target.TargetID}}}
	config := WorkloadPlanOwnerConfig{
		InstallationID: selection.InstallationID,
		Readers:        []WorkloadPlanPeer{{PeerURI: workloadTestCaller, Scopes: access}},
		Provisioners:   []WorkloadPlanPeer{{PeerURI: workloadTestCaller + "-provisioner", Scopes: access}},
		Fences: map[string]WorkloadFenceReader{target.TargetID: materialTestFence(func(_ context.Context, req WorkloadFenceQuery) (WorkloadFenceObservation, error) {
			if req.InstallationID != selection.InstallationID || req.Scope != selection.Scope || req.Target != target {
				t.Fatalf("fence checked a different scope: %+v", req)
			}
			digest := testPlanDigest
			if fixture.moveFenceAfter != "" && slices.Contains(fixture.events, fixture.moveFenceAfter) {
				digest = payloadTestApply
			}
			fixture.events = append(fixture.events, "fence")
			now := time.Now().UTC()
			return WorkloadFenceObservation{InventoryDigest: digest, SnapshotID: "test-fence", MeasuredAt: now, ReadAt: now}, nil
		})},
	}
	otherTarget := "another-direct-target"
	config.Fences[otherTarget] = materialTestFence(func(context.Context, WorkloadFenceQuery) (WorkloadFenceObservation, error) {
		t.Fatal("owner checked a fence for another target")
		return WorkloadFenceObservation{}, nil
	})
	config.DirectMaterials = map[string]WorkloadProfileVerifier{otherTarget: func(context.Context, *WorkloadPlan) (bool, error) {
		t.Fatal("owner checked material for another target")
		return false, nil
	}}
	if verify != nil {
		config.DirectMaterials[target.TargetID] = func(ctx context.Context, plan *WorkloadPlan) (bool, error) {
			fixture.events = append(fixture.events, "material")
			if plan.Target != target || plan.Scope != selection.Scope || plan.ComponentID != selection.ComponentID ||
				plan.ProfileID != selection.ProfileID || plan.ProfileDigest != data.ProfileDigest || plan.LaunchPlanDigest != data.LaunchPlanDigest ||
				plan.ClusterID != data.ClusterID || plan.NamespaceUID != data.NamespaceUID || plan.ServiceAccountUID != data.ServiceAccountUID ||
				data.DirectDelivery == nil || plan.DirectDelivery == nil || *plan.DirectDelivery != *data.DirectDelivery || plan.VaultAudience != data.VaultAudience ||
				len(plan.Bindings) != 1 || plan.Bindings[0].Kind != data.Bindings[0].Kind || !slices.Equal(plan.Render, data.Render) {
				t.Fatal("material verifier received an incomplete or foreign plan")
			}
			return verify(ctx, plan)
		}
	}
	reader, publisher, err := NewWorkloadPlanOwner(config, fixture.store)
	if err != nil {
		t.Fatal(err)
	}
	fixture.reader, fixture.publishHandler = reader, publisher
	return fixture
}

func (f *materialOwnerFixture) publish(t *testing.T, status int, steps ...string) {
	t.Helper()
	selection := f.record.Selection
	scope, err := newWireScope(selection.InstallationID, selection.Scope)
	if err != nil {
		t.Fatal(err)
	}
	response := callMaterialPlanOwner(t, f.publishHandler, approvedPlanPublishPath, workloadTestCaller+"-provisioner", workloadPlanPublication{
		Version: 1, Scope: scope, Target: selection.Target, ComponentID: selection.ComponentID, ProfileID: selection.ProfileID, Data: f.record.Data,
	})
	if response.Code != status || bytes.Contains(response.Body.Bytes(), []byte("private backend detail")) {
		t.Fatalf("publish returned status %d with body %q, want status %d", response.Code, response.Body.String(), status)
	}
	f.checkEvents(t, steps)
}

func (f *materialOwnerFixture) read(t *testing.T, steps ...string) wireResult {
	t.Helper()
	selection := f.record.Selection
	scope, err := newWireScope(selection.InstallationID, selection.Scope)
	if err != nil {
		t.Fatal(err)
	}
	response := callMaterialPlanOwner(t, f.reader, workloadReadbackPath, workloadTestCaller, workloadReadRequest{
		Version: 1, Scope: scope, RequestID: "plan-read",
		Items: []workloadReadItem{{ItemID: "plan", Kind: workloadPlanKind, Target: selection.Target,
			Selector: workloadTestBodyJSON(t, workloadPlanSelector{ComponentID: selection.ComponentID})}},
	})
	var body wireResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Results) != 1 {
		t.Fatalf("read response: %d %q", response.Code, response.Body.String())
	}
	f.checkEvents(t, steps)
	return body.Results[0]
}

func (f *materialOwnerFixture) checkEvents(t *testing.T, steps []string) {
	t.Helper()
	if !slices.Equal(f.events, steps) {
		t.Fatalf("owner events = %v, want %v", f.events, steps)
	}
	f.events = nil
}

func callMaterialPlanOwner(t *testing.T, handler http.Handler, path, peer string, packet any) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(workloadTestBodyJSON(t, packet)))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = workloadTestVerifiedPeer(t, newTransportTestCA(t), peer)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func workloadTestBodyJSON(t *testing.T, packet any) []byte {
	t.Helper()
	raw, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type materialTestFence func(context.Context, WorkloadFenceQuery) (WorkloadFenceObservation, error)

func (f materialTestFence) ReadWorkloadFence(ctx context.Context, query WorkloadFenceQuery) (WorkloadFenceObservation, error) {
	return f(ctx, query)
}

type materialPlanTestStore struct {
	events *[]string
	clock  time.Time
	plan   *ApprovedWorkloadPlan
}

func (s *materialPlanTestStore) PutApprovedWorkloadPlan(_ context.Context, plan ApprovedWorkloadPlan) (ApprovedWorkloadPlan, error) {
	*s.events = append(*s.events, "put")
	if s.plan == nil {
		plan.ApprovedAt = s.clock
		s.plan = &plan
	} else if s.plan.Selection != plan.Selection || !bytes.Equal(s.plan.Data, plan.Data) {
		return ApprovedWorkloadPlan{}, ErrWorkloadPlanConflict
	}
	s.plan.ReadAt = s.clock
	return *s.plan, nil
}

func (s *materialPlanTestStore) FindApprovedWorkloadPlan(_ context.Context, _ WorkloadProfileQuery) (*ApprovedWorkloadPlan, error) {
	*s.events = append(*s.events, "find")
	s.clock = s.clock.Add(time.Millisecond)
	if s.plan == nil {
		return nil, nil
	}
	plan := *s.plan
	plan.ReadAt = s.clock
	return &plan, nil
}
