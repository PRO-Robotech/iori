// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const profileProposalTestURI = "spiffe://d6.test/profile-proposal-verifier"

func TestApprovedPlanOwnerProfileProposalKeepsReadDeadlineOnRejection(t *testing.T) {
	f := newPlanProposalFixture(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, workloadProfileProposalPath,
		bytes.NewReader(workloadTestBodyJSON(t, f.packet())))
	request.TLS = f.peer
	request.Header.Set("Content-Type", "text/plain")
	response := &proposalDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	f.read.ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType || len(response.deadlines) != 1 ||
		!response.deadlines[0].After(before) || len(f.events) != 0 {
		t.Fatalf("unread rejected body lost its read deadline: status=%d deadlines=%v events=%v", response.Code, response.deadlines, f.events)
	}
}

type proposalDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *proposalDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestApprovedPlanOwnerProfileProposalAdmission(t *testing.T) {
	fixture := newPlanProposalFixture(t)
	ordinary := workloadTestVerifiedPeer(t, fixture.ca, workloadTestCaller)
	provisioner := workloadTestVerifiedPeer(t, fixture.ca, workloadTestCaller+"-provisioner")
	for _, test := range []struct {
		name   string
		path   string
		peer   *tls.ConnectionState
		edit   func(*workloadReadRequest)
		status int
	}{
		{name: "ordinary reader on proposal path", peer: ordinary, status: http.StatusForbidden},
		{name: "provisioner on proposal path", peer: provisioner, status: http.StatusForbidden},
		{name: "proposal peer on ordinary path", path: workloadReadbackPath, status: http.StatusForbidden},
		{name: "proposal peer on publish path", path: approvedPlanPublishPath, status: http.StatusForbidden},
		{name: "proposal key under readback URI", path: workloadReadbackPath,
			peer: fixture.reissueProposalKey(t, workloadTestCaller), status: http.StatusForbidden},
		{name: "proposal key under provisioner URI", path: approvedPlanPublishPath,
			peer: fixture.reissueProposalKey(t, workloadTestCaller+"-provisioner"), status: http.StatusForbidden},
		{name: "proposal URI without enrolled key",
			peer: workloadTestVerifiedPeer(t, fixture.ca, profileProposalTestURI), status: http.StatusForbidden},
		{name: "no mTLS", peer: &tls.ConnectionState{}, status: http.StatusForbidden},
		{name: "foreign installation", edit: func(p *workloadReadRequest) { p.Scope.InstallationID = "other-installation" }, status: http.StatusForbidden},
		{name: "foreign account", edit: func(p *workloadReadRequest) { p.Scope.Address.AccountID = "other-account" }, status: http.StatusForbidden},
		{name: "foreign project", edit: func(p *workloadReadRequest) { p.Scope.Address.ProjectID = "other-project" }, status: http.StatusForbidden},
		{name: "foreign application", edit: func(p *workloadReadRequest) { p.Scope.Address.ApplicationID = "iap-0123456789abcdeff" }, status: http.StatusForbidden},
		{name: "foreign environment", edit: func(p *workloadReadRequest) { p.Scope.Address.EnvironmentID = "ien-0123456789abcdeff" }, status: http.StatusForbidden},
		{name: "foreign target", edit: func(p *workloadReadRequest) {
			p.Items[0].Target.TargetID, p.Items[1].Target.TargetID = "elsewhere", "elsewhere"
		}, status: http.StatusForbidden},
		{name: "mixed targets", edit: func(p *workloadReadRequest) { p.Items[1].Target.TargetID = "elsewhere" }, status: http.StatusBadRequest},
		{name: "ordinary plan kind", edit: func(p *workloadReadRequest) { p.Items[1].Kind = workloadPlanKind }, status: http.StatusBadRequest},
		{name: "reversed items", edit: func(p *workloadReadRequest) { p.Items[0], p.Items[1] = p.Items[1], p.Items[0] }, status: http.StatusBadRequest},
		{name: "extra item", edit: func(p *workloadReadRequest) { p.Items = append(p.Items, p.Items[0]) }, status: http.StatusBadRequest},
		{name: "proposal without fence", edit: func(p *workloadReadRequest) { p.Items = p.Items[1:] }, status: http.StatusBadRequest},
		{name: "wrong fence id", edit: func(p *workloadReadRequest) { p.Items[0].ItemID = "elsewhere" }, status: http.StatusBadRequest},
		{name: "nonempty fence selector", edit: func(p *workloadReadRequest) { p.Items[0].Selector = json.RawMessage(`{"other":"value"}`) }, status: http.StatusBadRequest},
		{name: "foreign component", edit: func(p *workloadReadRequest) {
			p.Items[1].Selector = json.RawMessage(`{"componentId":"other","profileId":"profile-1"}`)
		}, status: http.StatusForbidden},
		{name: "foreign profile", edit: func(p *workloadReadRequest) {
			p.Items[1].Selector = json.RawMessage(`{"componentId":"web","profileId":"other"}`)
		}, status: http.StatusForbidden},
		{name: "omitted profile", edit: func(p *workloadReadRequest) {
			p.Items[1].Selector = json.RawMessage(`{"componentId":"web"}`)
		}, status: http.StatusBadRequest},
		{name: "foreign singleton", edit: func(p *workloadReadRequest) {
			p.Items, p.Scope.Address.EnvironmentID = p.Items[:1], "ien-0123456789abcdeff"
			p.Items[0].ItemID = "plan"
		}, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, peer, packet := test.path, test.peer, fixture.packet()
			if path == "" {
				path = workloadProfileProposalPath
			}
			if peer == nil {
				peer = fixture.peer
			}
			if test.edit != nil {
				test.edit(&packet)
			}
			result := fixture.call(t.Context(), t, path, peer, packet)
			if result.Code != test.status || len(fixture.events) != 0 {
				t.Fatalf("status=%d want=%d, events=%v", result.Code, test.status, fixture.events)
			}
		})
	}
}

func TestApprovedPlanOwnerProfileProposalFencesBeforeApproval(t *testing.T) {
	for _, test := range []struct {
		name   string
		edit   func(*planProposalFixture)
		status int
		row    string
		events []string
	}{
		{name: "canonical immutable direct proposal", status: http.StatusOK,
			row: statusevidence.Confirmed, events: []string{"fence", "find"}},
		{name: "unknown approval", edit: func(f *planProposalFixture) { f.store.plan = nil },
			status: http.StatusOK, row: statusevidence.MissingOrMismatch, events: []string{"fence", "find"}},
		{name: "closed or unavailable fence", edit: func(f *planProposalFixture) { f.fenceErr = errors.New("private Effect error") },
			status: http.StatusServiceUnavailable, events: []string{"fence"}},
		{name: "stale fence", edit: func(f *planProposalFixture) { f.fenceAt = f.fenceAt.Add(-time.Minute) },
			status: http.StatusServiceUnavailable, events: []string{"fence"}},
		{name: "invalid fence snapshot", edit: func(f *planProposalFixture) { f.fenceSnapshot = "" },
			status: http.StatusServiceUnavailable, events: []string{"fence"}},
		{name: "unavailable WAL", edit: func(f *planProposalFixture) { f.store.err = errors.New("private WAL error") },
			status: http.StatusOK, row: statusevidence.Unavailable, events: []string{"fence", "find"}},
		{name: "foreign row", edit: func(f *planProposalFixture) { f.store.plan.Selection.ComponentID = "other" },
			status: http.StatusOK, row: statusevidence.Unavailable, events: []string{"fence", "find"}},
		{name: "noncanonical row", edit: func(f *planProposalFixture) { f.store.plan.Data = append(f.store.plan.Data, ' ') },
			status: http.StatusOK, row: statusevidence.Unavailable, events: []string{"fence", "find"}},
		{name: "direct material without federation", edit: func(f *planProposalFixture) {
			f.store.plan.Data = bytes.Replace(f.store.plan.Data,
				[]byte(`,"federationTokenAudience":"`+federationAudienceFixture+`"`), nil, 1)
		}, status: http.StatusOK, row: statusevidence.Unavailable, events: []string{"fence", "find"}},
		{name: "legacy material", edit: func(f *planProposalFixture) {
			f.store.plan.Data, _ = json.Marshal(profileOwnerTestPlan(f.selection.ProfileID))
		}, status: http.StatusOK, row: statusevidence.Unavailable, events: []string{"fence", "find"}},
		{name: "cancelled read", edit: func(f *planProposalFixture) { f.cancel() },
			status: http.StatusServiceUnavailable},
		{name: "peer no longer valid after WAL", edit: func(f *planProposalFixture) {
			f.store.afterFind = func() {
				leaf := *f.peer.PeerCertificates[0]
				leaf.NotAfter = time.Now().Add(-time.Second)
				f.peer.PeerCertificates[0], f.peer.VerifiedChains[0][0] = &leaf, &leaf
			}
		}, status: http.StatusServiceUnavailable, events: []string{"fence", "find"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPlanProposalFixture(t)
			if test.edit != nil {
				test.edit(f)
			}
			packet := f.packet()
			reply := f.call(f.ctx, t, workloadProfileProposalPath, f.peer, packet)
			if reply.Code != test.status || !slices.Equal(f.events, test.events) ||
				bytes.Contains(reply.Body.Bytes(), []byte("private")) {
				t.Fatalf("status=%d want=%d, events=%v want=%v, reply=%s", reply.Code, test.status, f.events, test.events, reply.Body)
			}
			if test.status != http.StatusOK {
				return
			}
			var body wireResponse
			if err := decodeObject(reply.Body.Bytes(), &body); err != nil || body.Scope != packet.Scope ||
				body.RequestID != packet.RequestID || len(body.Results) != 2 {
				t.Fatalf("invalid proposal response: %s (%v)", reply.Body, err)
			}
			fence, proposal := body.Results[0], body.Results[1]
			if fence.ItemID != profileFenceItemID || fence.Result != statusevidence.Confirmed ||
				proposal.ItemID != profilePlanItemID || proposal.Target != f.selection.Target ||
				proposal.Kind != workloadProfileProposalKind || proposal.Result != test.row {
				t.Fatalf("unexpected result: %+v", body.Results)
			}
			match := test.row == statusevidence.Confirmed
			if (proposal.Value != nil) != match || (match && !bytes.Equal(proposal.Value.Data, f.store.plan.Data)) {
				t.Fatal("proposal value differs from the exact canonical approval")
			}

			f.events = nil
			f.fenceSnapshot, f.fenceAt = "closing-fence", time.Now().UTC()
			packet.Items, packet.RequestID = packet.Items[:1], "closing-read"
			packet.Items[0].ItemID = "plan"
			reply = f.call(f.ctx, t, workloadProfileProposalPath, f.peer, packet)
			body = wireResponse{}
			if reply.Code != http.StatusOK || decodeObject(reply.Body.Bytes(), &body) != nil || !slices.Equal(f.events, []string{"fence"}) ||
				body.RequestID != packet.RequestID || len(body.Results) != 1 || body.Results[0].Result != statusevidence.Confirmed ||
				body.Results[0].Value == nil || body.Results[0].Value.SnapshotID != "closing-fence" {
				t.Fatalf("closing request did not independently read the fence: %s, events=%v", reply.Body, f.events)
			}
		})
	}
}

func TestApprovedPlanOwnerProfileProposalPreservesSnapshotIdentity(t *testing.T) {
	f := newPlanProposalFixture(t)
	plan := f.store.plan
	type originalSelection struct {
		InstallationID string
		Scope          statusevidence.Scope
		Target         store.FenceTarget
		ComponentID    string
		ProfileID      string
	}
	selection := originalSelection{
		InstallationID: f.selection.InstallationID, Scope: f.selection.Scope, Target: f.selection.Target,
		ComponentID: f.selection.ComponentID, ProfileID: f.selection.ProfileID,
	}
	original := workloadTestBodyJSON(t, struct {
		Selection  originalSelection
		Data       json.RawMessage
		ApprovedAt time.Time
	}{selection, plan.Data, plan.ApprovedAt.UTC()})
	originalDigest := sha256.Sum256(original)
	value := approvedPlanValue(*plan, f.selection)
	if value == nil || value.SnapshotID != "plan-"+hex.EncodeToString(originalDigest[:]) {
		t.Fatalf("proposal changed the existing stored plan identity: %+v", value)
	}
	if !bytes.Equal(workloadTestBodyJSON(t, selection), workloadTestBodyJSON(t, f.selection)) {
		t.Fatal("proposal changed the existing Plan selection on the signed wire")
	}
}

func TestApprovedPlanOwnerProfileProposalPreservesOrdinaryRoles(t *testing.T) {
	f := newPlanProposalFixture(t)
	f.allowMaterialRead = true
	packet := f.packet()
	ordinary := workloadTestVerifiedPeer(t, f.ca, workloadTestCaller)
	reply := f.call(f.ctx, t, workloadReadbackPath, ordinary, packet)
	if reply.Code != http.StatusBadRequest || len(f.events) != 0 {
		t.Fatalf("ordinary endpoint accepted a proposal: status=%d events=%v", reply.Code, f.events)
	}

	packet.Items[1].Kind = workloadPlanKind
	reply = f.call(f.ctx, t, workloadReadbackPath, ordinary, packet)
	var body wireResponse
	if reply.Code != http.StatusOK || decodeObject(reply.Body.Bytes(), &body) != nil || len(body.Results) != 2 ||
		body.Results[1].Kind != workloadPlanKind || body.Results[1].Result != statusevidence.Confirmed ||
		!slices.Equal(f.events, []string{"fence", "find", "material", "fence"}) {
		t.Fatalf("ordinary Plan read failed to check live material: status=%d events=%v, reply=%s", reply.Code, f.events, reply.Body)
	}

	f.events = nil
	provisioner := workloadTestVerifiedPeer(t, f.ca, workloadTestCaller+"-provisioner")
	reply = f.call(f.ctx, t, approvedPlanPublishPath, provisioner, workloadPlanPublication{
		Version: 1, Scope: packet.Scope, Target: f.selection.Target,
		ComponentID: f.selection.ComponentID, ProfileID: f.selection.ProfileID, Data: f.store.plan.Data,
	})
	if reply.Code != http.StatusNoContent || !slices.Equal(f.events, []string{"fence", "material", "fence", "put", "fence"}) {
		t.Fatalf("ordinary publication failed: status=%d events=%v", reply.Code, f.events)
	}
}

func TestApprovedPlanOwnerProfileProposalConfiguration(t *testing.T) {
	fixture := newPlanProposalFixture(t)
	for _, test := range []struct {
		name string
		edit func(*WorkloadPlanOwnerConfig)
	}{
		{name: "no installed direct material", edit: func(c *WorkloadPlanOwnerConfig) { c.DirectMaterials = nil }},
		{name: "reader role reuse", edit: func(c *WorkloadPlanOwnerConfig) { c.ProfileProposalReaders[0].PeerURI = c.Readers[0].PeerURI }},
		{name: "provisioner role reuse", edit: func(c *WorkloadPlanOwnerConfig) { c.ProfileProposalReaders[0].PeerURI = c.Provisioners[0].PeerURI }},
		{name: "key reuse across unrelated URIs", edit: func(c *WorkloadPlanOwnerConfig) {
			peer := c.ProfileProposalReaders[0]
			peer.PeerURI = "spiffe://d6.test/other-proposal"
			c.ProfileProposalReaders = append(c.ProfileProposalReaders, peer)
		}},
		{name: "ambiguous scope per URI", edit: func(c *WorkloadPlanOwnerConfig) {
			peer := c.ProfileProposalReaders[0]
			peer.ComponentID, peer.PeerKeySHA256 = "other", sha256.Sum256([]byte("other key"))
			c.ProfileProposalReaders = append(c.ProfileProposalReaders, peer)
		}},
		{name: "missing pin", edit: func(c *WorkloadPlanOwnerConfig) { c.ProfileProposalReaders[0].PeerKeySHA256 = [sha256.Size]byte{} }},
		{name: "noncanonical application", edit: func(c *WorkloadPlanOwnerConfig) { c.ProfileProposalReaders[0].ApplicationID = "web" }},
		{name: "omitted profile", edit: func(c *WorkloadPlanOwnerConfig) { c.ProfileProposalReaders[0].ProfileID = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fixture.config
			config.ProfileProposalReaders = slices.Clone(config.ProfileProposalReaders)
			test.edit(&config)
			if _, _, err := NewWorkloadPlanOwner(config, fixture.store); !errors.Is(err, errOwnerConfig) {
				t.Fatalf("configuration returned %v, want invalid owner configuration", err)
			}
		})
	}
}

type planProposalTestStore struct {
	materialPlanTestStore
	want      WorkloadProfileQuery
	err       error
	t         *testing.T
	afterFind func()
}

func (s *planProposalTestStore) FindApprovedWorkloadPlan(ctx context.Context, selection WorkloadProfileQuery) (*ApprovedWorkloadPlan, error) {
	if selection != s.want {
		s.t.Fatalf("WAL selection = %+v, want %+v", selection, s.want)
	}
	plan, err := s.materialPlanTestStore.FindApprovedWorkloadPlan(ctx, selection)
	if s.afterFind != nil {
		s.afterFind()
	}
	if s.err != nil {
		return nil, s.err
	}
	return plan, err
}

type planProposalFixture struct {
	config            WorkloadPlanOwnerConfig
	read              http.Handler
	publish           http.Handler
	ca                transportTestCA
	peer              *tls.ConnectionState
	selection         WorkloadProfileQuery
	store             *planProposalTestStore
	events            []string
	ctx               context.Context
	cancel            context.CancelFunc
	fenceAt           time.Time
	fenceSnapshot     string
	fenceErr          error
	allowMaterialRead bool
}

func newPlanProposalFixture(t *testing.T) *planProposalFixture {
	t.Helper()
	query, target := workloadPlanTestQuery(t)
	selection := WorkloadProfileQuery{InstallationID: "test-installation", Scope: query.Scope, Target: target,
		ComponentID: query.ComponentID, ProfileID: query.ProfileID}
	address := selection.Scope.Address
	data := profileOwnerTestPlan(selection.ProfileID)
	data.VaultAuthMount, data.VaultRole = "", ""
	data.DirectDelivery = &DirectDeliveryPlan{
		ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest,
		SubjectTokenAudience: "urn:kaname:exchange", FederationTokenAudience: federationAudienceFixture,
	}
	now := time.Now().UTC()
	record := ApprovedWorkloadPlan{Selection: selection, Data: workloadTestBodyJSON(t, data), ApprovedAt: now, ReadAt: now}
	f := &planProposalFixture{ca: newTransportTestCA(t), selection: selection, fenceAt: now, fenceSnapshot: "opening-fence"}
	f.ctx, f.cancel = context.WithCancel(t.Context())
	t.Cleanup(f.cancel)
	f.peer = workloadTestVerifiedPeer(t, f.ca, profileProposalTestURI)
	f.store = &planProposalTestStore{materialPlanTestStore: materialPlanTestStore{events: &f.events, clock: now, plan: &record}, want: selection, t: t}
	scope := []WorkloadOwnerScope{{AccountID: address.AccountID, ProjectID: address.ProjectID, TargetIDs: []string{target.TargetID}}}
	f.config = WorkloadPlanOwnerConfig{
		InstallationID: selection.InstallationID,
		Readers:        []WorkloadPlanPeer{{PeerURI: workloadTestCaller, Scopes: scope}},
		Provisioners:   []WorkloadPlanPeer{{PeerURI: workloadTestCaller + "-provisioner", Scopes: scope}},
		ProfileProposalReaders: []WorkloadPlanProfileProposalReader{{
			PeerURI: profileProposalTestURI, PeerKeySHA256: sha256.Sum256(f.peer.PeerCertificates[0].RawSubjectPublicKeyInfo),
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			TargetID: target.TargetID, ComponentID: selection.ComponentID, ProfileID: selection.ProfileID,
		}},
		Fences: map[string]WorkloadFenceReader{target.TargetID: materialTestFence(func(_ context.Context, found WorkloadFenceQuery) (WorkloadFenceObservation, error) {
			f.events = append(f.events, "fence")
			if found != selection.fenceQuery() {
				t.Fatalf("Effect selection = %+v", found)
			}
			return WorkloadFenceObservation{InventoryDigest: testPlanDigest, SnapshotID: f.fenceSnapshot, MeasuredAt: f.fenceAt, ReadAt: f.fenceAt}, f.fenceErr
		})},
		DirectMaterials: map[string]WorkloadProfileVerifier{target.TargetID: func(context.Context, *WorkloadPlan) (bool, error) {
			if !f.allowMaterialRead {
				t.Fatal("Plan owner queried Kubernetes on the private proposal path")
			}
			f.events = append(f.events, "material")
			return true, nil
		}},
	}
	var err error
	f.read, f.publish, err = NewWorkloadPlanOwner(f.config, f.store)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *planProposalFixture) packet() workloadReadRequest {
	scope, _ := newWireScope(f.selection.InstallationID, f.selection.Scope)
	return workloadReadRequest{Version: 1, Scope: scope, RequestID: "proposal-read", Items: []workloadReadItem{
		{ItemID: profileFenceItemID, Kind: "fence", Target: f.selection.Target, Selector: json.RawMessage(`{}`)},
		{ItemID: profilePlanItemID, Kind: workloadProfileProposalKind, Target: f.selection.Target,
			Selector: json.RawMessage(`{"componentId":"web","profileId":"profile-1"}`)},
	}}
}

func (f *planProposalFixture) call(ctx context.Context, t *testing.T, path string, peer *tls.ConnectionState, packet any) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(workloadTestBodyJSON(t, packet)))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = peer
	response := httptest.NewRecorder()
	if path == approvedPlanPublishPath {
		f.publish.ServeHTTP(response, request)
	} else {
		f.read.ServeHTTP(response, request)
	}
	return response
}

func (f *planProposalFixture) reissueProposalKey(t *testing.T, uri string) *tls.ConnectionState {
	t.Helper()
	proposal := f.peer.PeerCertificates[0]
	selector := &url.URL{Scheme: "spiffe", Opaque: uri[len("spiffe:"):]}
	template := &x509.Certificate{
		Subject: proposal.Subject, NotBefore: proposal.NotBefore, NotAfter: proposal.NotAfter,
		KeyUsage: proposal.KeyUsage, ExtKeyUsage: proposal.ExtKeyUsage, URIs: []*url.URL{selector},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, f.ca.cert, proposal.PublicKey, f.ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, f.ca.cert}}}
}
