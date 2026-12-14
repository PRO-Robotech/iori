// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestProjectionMetadataLifecycleRequiresFreshAuthenticationAtEveryPhase(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	begin, advance, seal := f.packets(t)
	f.assert(t, ProjectionMetadataBeginPath, begin, nil, http.StatusOK)
	f.assert(t, ProjectionMetadataAdvancePath, advance, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer revoked-projection")
	}, http.StatusUnauthorized)
	f.assert(t, ProjectionMetadataAdvancePath, advance, nil, http.StatusNoContent)

	f.actor.ExpiresAt = time.Now().Add(-time.Second)
	f.assert(t, ProjectionMetadataSealPath, seal, nil, http.StatusUnauthorized)
	f.actor.ExpiresAt = time.Now().Add(time.Minute)
	f.assert(t, ProjectionMetadataSealPath, seal, nil, http.StatusNoContent)
	f.profile.SubjectID = "service_account:replacement-controller"
	f.assert(t, ProjectionMetadataSealPath, seal, nil, http.StatusUnauthorized)

	want := []string{"profile", "oauth", "begin", "profile", "profile", "oauth", "profile", "oauth", "advance", "profile",
		"profile", "oauth", "profile", "oauth", "seal", "profile", "profile", "oauth"}
	if !slices.Equal(f.trace, want) {
		t.Fatalf("phase trace %v, want %v", f.trace, want)
	}
	if f.begin.Query != f.request.Query || f.begin.Digest == "" || f.begin.Digest != f.advanceDigest ||
		f.begin.Digest != f.sealDigest || !f.begin.Deadline.Equal(begin.Deadline) {
		t.Fatalf("phases did not share the exact authenticated request and caller deadline")
	}
}

func TestProjectionMetadataBeginReturnsOnlyRequestBoundAuthenticatedAbsence(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	f.absentBegin = true
	begin, _, _ := f.packets(t)
	response := f.assert(t, ProjectionMetadataBeginPath, begin, nil, http.StatusOK)
	var reply projectionMetadataAbsentReply
	if !decodeObservationPacket(response.Body.Bytes(), &reply) || reply.Version != f.request.Version ||
		reply.Status != projectionMetadataAbsent || reply.RequestDigest == "" || reply.RequestDigest != f.begin.Digest ||
		!slices.Equal(f.trace, []string{"profile", "oauth", "begin", "profile"}) {
		t.Fatalf("Begin returned an unauthenticated absence or changed its request binding: %s, %v", response.Body, f.trace)
	}
	f.withdrawDuringBegin = true
	response = f.assert(t, ProjectionMetadataBeginPath, begin, nil, http.StatusForbidden)
	if strings.Contains(response.Body.String(), reply.RequestDigest) {
		t.Fatal("withdrawn profile received a request-bound absence")
	}
}

func TestProjectionMetadataLifecycleRechecksEnrollmentBeforeAdvance(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	_, advance, _ := f.packets(t)
	f.withdrawDuringAdvance = true
	f.assert(t, ProjectionMetadataAdvancePath, advance, nil, http.StatusForbidden)
	if f.advanceDigest != "" || !slices.Equal(f.trace, []string{"profile", "oauth", "advance", "profile"}) {
		t.Fatalf("late withdrawal did not stop acceptance: %v", f.trace)
	}
}

func TestProjectionMetadataLifecycleRejectsAnAliasedSignedScope(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	other := f.slot
	other.ID = "second-deployment"
	other.Profile.PeerURI = "spiffe://site.test/second-projection"
	other.Profile.ClientID = "second-projection-client"
	other.PeerKeySHA256 = [sha256.Size]byte{3}
	if _, err := NewProjectionMetadataLifecycleHandler(f.handler.verifier, []ProjectionMetadataLifecycleSlot{f.slot, other}); err == nil {
		t.Fatal("separate private identities can select the same signed scope")
	}
}

func TestProjectionMetadataLifecycleRejectsTransportAndCredentialSubstitution(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	begin, _, _ := f.packets(t)
	peer := f.peer.Leaf.URIs[0]
	wrongKey := issueCertificate(t, 13, &f.ca, x509.ExtKeyUsageClientAuth, peer)
	wrongURI, err := url.Parse("spiffe://site.test/plan-owner")
	if err != nil {
		t.Fatal(err)
	}
	wrongRole := issuePlanPeerWithKey(t, f.ca, 14, wrongURI, f.peer.PrivateKey.(crypto.Signer))
	if !f.handler.ReservesPeer(f.state(wrongRole)) || !f.handler.ReservesPeer(f.state(wrongKey)) {
		t.Fatal("the router cannot recognize each half of a reserved enrollment")
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"no mTLS", func(r *http.Request) { r.TLS = nil }},
		{"unverified mTLS", func(r *http.Request) { r.TLS.VerifiedChains = nil }},
		{"HTTP1", func(r *http.Request) { r.ProtoMajor = 1 }},
		{"same URI wrong SPKI", func(r *http.Request) { r.TLS = f.state(wrongKey) }},
		{"same SPKI wrong URI", func(r *http.Request) { r.TLS = f.state(wrongRole) }},
		{"duplicate bearer", func(r *http.Request) { r.Header.Add("Authorization", "Bearer duplicate") }},
		{"wrong bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other-role") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.assert(t, ProjectionMetadataBeginPath, begin, tc.change, http.StatusUnauthorized)
		})
	}
	f.profile.ClientID = "withdrawn-private-client"
	f.assert(t, ProjectionMetadataBeginPath, begin, nil, http.StatusUnauthorized)
	f.profile = f.slot.Profile
	f.actor.ExpiresAt = time.Now().Add(-time.Second)
	f.assert(t, ProjectionMetadataBeginPath, begin, nil, http.StatusUnauthorized)
	if slices.Contains(f.trace, "begin") {
		t.Fatalf("a rejected caller reached the coordinator: %v", f.trace)
	}
}

func TestProjectionMetadataLifecycleRejectsAmbiguousWireAndACLResult(t *testing.T) {
	f := newProjectionMetadataLifecycleFixture(t)
	begin, advance, seal := f.packets(t)
	for _, path := range []string{ProjectionMetadataBeginPath + "?query=alternate",
		projectionMetadataLifecyclePrefix + "%62egin", "/internal/v1/workload-observation/%70rojection-metadata/begin",
		"/internal/v1/workload-observation/other/../projection-metadata/begin",
		strings.TrimSuffix(projectionMetadataLifecyclePrefix, "/"), projectionMetadataLifecyclePrefix + "future"} {
		if !reservesProjectionMetadataLifecyclePath(httptest.NewRequest(http.MethodPost, path, nil)) {
			t.Fatalf("the router would release the lifecycle path %s", path)
		}
		f.assert(t, path, begin, nil, http.StatusNotFound)
	}
	f.assert(t, ProjectionMetadataBeginPath, begin, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed)

	canonical, err := json.Marshal(begin)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		append([]byte(" "), canonical...),
		append([]byte(`{"version":1,`), canonical[1:]...),
		append([]byte(`{"subjectToken":"rejected",`), canonical[1:]...),
		append([]byte(`{"job":{},`), canonical[1:]...),
	} {
		f.assert(t, ProjectionMetadataBeginPath, json.RawMessage(raw), nil, http.StatusBadRequest)
	}
	f.assert(t, ProjectionMetadataBeginPath, json.RawMessage(`"`+strings.Repeat("x", workloadobservation.MaxProjectionMetadataRequestBytes)+`"`),
		nil, http.StatusRequestEntityTooLarge)
	wrong := begin
	wrong.Query.Scope.ServiceAccountUID = uuid.NewString()
	f.assert(t, ProjectionMetadataBeginPath, wrong, nil, http.StatusForbidden)
	wrong = begin
	wrong.Query.Vault.KVMount = "kv-other"
	f.assert(t, ProjectionMetadataBeginPath, wrong, nil, http.StatusForbidden)

	badAdvance := advance
	badAdvance.Applied.Revision = "02"
	f.assert(t, ProjectionMetadataAdvancePath, badAdvance, nil, http.StatusForbidden)
	badAdvance = advance
	badAdvance.Query.MaterialDigest = projectionMetadataTestDigest("9")
	f.assert(t, ProjectionMetadataAdvancePath, badAdvance, nil, http.StatusForbidden)
	badAdvance = advance
	badAdvance.RequestID = uuid.NewString()
	f.assert(t, ProjectionMetadataAdvancePath, badAdvance, nil, http.StatusForbidden)
	badSeal := seal
	badSeal.Applied.Digest = projectionMetadataTestDigest("8")
	f.assert(t, ProjectionMetadataSealPath, badSeal, nil, http.StatusForbidden)
	badSeal = seal
	badSeal.Outcomes = badSeal.Outcomes[:len(badSeal.Outcomes)-1]
	f.assert(t, ProjectionMetadataSealPath, badSeal, nil, http.StatusBadRequest)
	for _, forbidden := range []string{"begin", "advance", "seal"} {
		if slices.Contains(f.trace, forbidden) {
			t.Fatalf("malformed wire or mismatched result reached %s: %v", forbidden, f.trace)
		}
	}
}

type projectionMetadataLifecycleFixture struct {
	handler                   *ProjectionMetadataLifecycleHandler
	ca, peer                  tls.Certificate
	profile                   ControllerProfile
	slot                      ProjectionMetadataLifecycleSlot
	actor                     access.Actor
	request                   ProjectionMetadataLifecycleRequest
	begin                     workloadobservation.ProjectionMetadataRequest
	advanceDigest, sealDigest string
	trace                     []string
	absentBegin               bool
	withdrawDuringBegin       bool
	withdrawDuringAdvance     bool
}

func newProjectionMetadataLifecycleFixture(t *testing.T) *projectionMetadataLifecycleFixture {
	t.Helper()
	ca := issueCertificate(t, 11, nil, 0)
	uri, err := url.Parse("spiffe://site.test/deployment-projection")
	if err != nil {
		t.Fatal(err)
	}
	peer := issueCertificate(t, 12, &ca, x509.ExtKeyUsageClientAuth, uri)
	query := workloadobservation.ProjectionMetadataQuery{
		Scope: workloaddelivery.Scope{
			InstallationID: "installation", ClusterID: "cluster", AccountID: "account", ProjectID: "project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001", ComponentID: "component",
			NamespaceUID: uuid.NewString(), ServiceAccountUID: uuid.NewString(), ProfileID: "profile",
			ProfileDigest: projectionMetadataTestDigest("a"), LaunchPlanDigest: projectionMetadataTestDigest("b"),
			VaultNamespace: "team", AssignmentGeneration: "4", Revision: "7",
		},
		Vault:         workloadobservation.ProjectionMetadataVault{Origin: "https://vault.site.test", KVMount: "kv", Namespace: "team", AuthMode: vaultkv.AuthProtectedOAuth},
		FenceTargetID: "workload", ProtectedTargetsDigest: projectionMetadataTestDigest("c"), FenceInventoryDigest: projectionMetadataTestDigest("d"),
		MaterialDigest: projectionMetadataTestDigest("e"), ACLDigest: projectionMetadataTestDigest("f"),
		VaultAudience: "vault-private", ServiceAccountID: "workload-account", ClientID: "workload-client",
	}
	targetScope, valid := query.TargetScope()
	if !valid {
		t.Fatal("test query is invalid")
	}
	pin := workloadobservation.ObservationOpeningScopePin{Address: targetScope.Address, ClusterID: "cluster",
		ControllerID: "controller", WorkloadTargetID: "workload", ComponentID: "component"}
	profile := ControllerProfile{PeerURI: uri.String(), SubjectID: "service_account:controller", ClientID: "projection-client", AccountID: "account"}
	actor := access.Actor{SubjectID: profile.SubjectID, ClientID: profile.ClientID, AccountID: profile.AccountID, ExpiresAt: time.Now().Add(time.Minute)}
	f := &projectionMetadataLifecycleFixture{ca: ca, peer: peer, profile: profile, actor: actor,
		request: ProjectionMetadataLifecycleRequest{Version: workloadobservation.ProjectionMetadataLifecycleVersion,
			Slot: "deployment", RequestID: uuid.NewString(), Query: query}}

	projectionURI := "spiffe://site.test/deployment-projection-receipt"
	graph, err := workloadobservation.NewProjectionMetadataObservationGraph(query.Scope.InstallationID, projectionURI,
		projectionMetadataTestReceiptVerifier(t, workloadobservation.ReceiptEffectRole, "spiffe://site.test/effect-receipt", 81),
		projectionMetadataTestReceiptVerifier(t, workloadobservation.ReceiptPlanRole, "spiffe://site.test/plan-receipt", 82),
		projectionMetadataTestReceiptVerifier(t, workloadobservation.ReceiptProjectionRole, projectionURI, 83),
	)
	if err != nil {
		t.Fatal(err)
	}
	trust := workloadobservation.ObservationOpeningTrust{Graph: graph, Issuer: "spiffe://site.test/iori-opening",
		KeyID: "opening-key", Authority: [sha256.Size]byte{1}, Scope: pin}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{84}, ed25519.SeedSize))
	signer, err := workloadobservation.NewProjectionMetadataOpeningSigner(trust, key)
	if err != nil {
		t.Fatal(err)
	}
	openings, err := workloadobservation.NewProjectionMetadataOpeningVerifier(trust, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	f.slot = ProjectionMetadataLifecycleSlot{ID: f.request.Slot, InstallationID: query.Scope.InstallationID,
		Profile: profile, PeerKeySHA256: sha256.Sum256(peer.Leaf.RawSubjectPublicKeyInfo), Target: pin,
		ProfileID: query.Scope.ProfileID, ProfileDigest: query.Scope.ProfileDigest,
		NamespaceUID: query.Scope.NamespaceUID, ServiceAccountUID: query.Scope.ServiceAccountUID,
		Vault: vaultkv.Endpoint(query.Vault), VaultAudience: query.VaultAudience, ServiceAccountID: query.ServiceAccountID, ClientID: query.ClientID,
		Signer: signer, Openings: openings, Coordinator: f,
	}
	verifier, err := NewBoundControllerVerifier(f, f, ControllerAudiences{Public: "public", Private: f.Audience()})
	if err != nil {
		t.Fatal(err)
	}
	f.handler, err = NewProjectionMetadataLifecycleHandler(verifier, []ProjectionMetadataLifecycleSlot{f.slot})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func projectionMetadataTestReceiptVerifier(t *testing.T, role workloadobservation.ReceiptRole, iri string, seed byte) *workloadobservation.OwnerReceiptVerifier {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	verifier, err := workloadobservation.NewProjectionMetadataOwnerReceiptVerifier(
		workloadobservation.ReceiptOwner{Role: role, Identity: iri}, "receipt-key", key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func projectionMetadataTestDigest(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

func (f *projectionMetadataLifecycleFixture) packets(t *testing.T) (ProjectionMetadataBeginRequest, ProjectionMetadataAdvanceRequest, ProjectionMetadataSealRequest) {
	t.Helper()
	queryDigest, err := workloadobservation.ProjectionMetadataRequestDigest(workloadobservation.ProjectionMetadataIdentity{
		PeerURI: f.profile.PeerURI, PeerKeySHA256: f.slot.PeerKeySHA256, SubjectID: f.actor.SubjectID,
		ClientID: f.actor.ClientID, AccountID: f.actor.AccountID,
	}, f.request.Slot, f.request.RequestID, f.request.Query)
	if err != nil {
		t.Fatal(err)
	}
	applied := workloadobservation.ProjectionMetadataAppliedACL{Revision: "2", Digest: projectionMetadataTestDigest("2")}
	transitionDigest, err := applied.ResultDigest(queryDigest)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := make([]workloadobservation.ObservationOutcome, projectionMetadataSteps)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for i := range outcomes {
		outcomes[i] = workloadobservation.ObservationOutcome{
			Claim:        walauthority.ObservationClaim{Step: uint16(i + 1), Nonce: uuid.New(), Binding: [sha256.Size]byte{1}, ClaimedAt: now},
			ResultDigest: projectionMetadataTestDigest("1"), MeasuredAt: now, Receipt: "owner-receipt",
		}
	}
	outcomes[workloadobservation.ProjectionMetadataTransitionStep-1].ResultDigest = transitionDigest
	return ProjectionMetadataBeginRequest{ProjectionMetadataLifecycleRequest: f.request, Deadline: now.Add(2 * time.Second)},
		ProjectionMetadataAdvanceRequest{ProjectionMetadataLifecycleRequest: f.request, Opening: "opening", Selector: projectionMetadataTestDigest("3"),
			Reservation: "reservation", Applied: applied, Outcome: outcomes[workloadobservation.ProjectionMetadataTransitionStep-1]},
		ProjectionMetadataSealRequest{ProjectionMetadataLifecycleRequest: f.request, CloseHandle: "close", Applied: applied, Outcomes: outcomes}
}

func (f *projectionMetadataLifecycleFixture) state(cert tls.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert.Leaf},
		VerifiedChains: [][]*x509.Certificate{{cert.Leaf, f.ca.Leaf}}}
}

func (f *projectionMetadataLifecycleFixture) assert(t *testing.T, path string, packet any,
	change func(*http.Request), code int,
) *httptest.ResponseRecorder {
	t.Helper()
	raw, isRaw := packet.(json.RawMessage)
	if !isRaw {
		var err error
		raw, err = json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	request.ProtoMajor, request.TLS = 2, f.state(f.peer)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer current-projection")
	if change != nil {
		change(request)
	}
	reply := httptest.NewRecorder()
	f.handler.ServeHTTP(reply, request)
	if reply.Code != code {
		t.Fatalf("%s got %d, want %d: %s", path, reply.Code, code, reply.Body.String())
	}
	return reply
}

func (*projectionMetadataLifecycleFixture) Audience() string { return "private-projection" }

func (f *projectionMetadataLifecycleFixture) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	f.trace = append(f.trace, "oauth")
	if bearer != "current-projection" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return f.actor, nil
}

func (f *projectionMetadataLifecycleFixture) ReadControllerProfile(_ context.Context, peer string) (ControllerProfile, bool, error) {
	f.trace = append(f.trace, "profile")
	return f.profile, f.profile.PeerURI == peer, nil
}

func (f *projectionMetadataLifecycleFixture) BeginSigned(ctx context.Context, request workloadobservation.ProjectionMetadataRequest,
	_ *workloadobservation.ObservationOpeningSigner, recheck func(context.Context) error,
) (workloadobservation.ProjectionMetadataOpenings, error) {
	f.trace = append(f.trace, "begin")
	if f.withdrawDuringBegin {
		f.profile.ClientID = "withdrawn"
	}
	if err := recheck(ctx); err != nil {
		return workloadobservation.ProjectionMetadataOpenings{}, err
	}
	f.begin = request
	if f.absentBegin {
		return workloadobservation.ProjectionMetadataOpenings{}, workloadobservation.ErrProjectionMetadataAbsent
	}
	return workloadobservation.ProjectionMetadataOpenings{
		Openings: []string{"one", "two", "three", "four", "five", "six", "seven"}, CloseHandle: "close",
	}, nil
}

func (f *projectionMetadataLifecycleFixture) AdvanceAcrossACL(ctx context.Context, digest, _, _, _ string,
	_ workloadobservation.ObservationOutcome, _ *workloadobservation.ObservationOpeningVerifier, recheck func(context.Context) error,
) error {
	f.trace = append(f.trace, "advance")
	if f.withdrawDuringAdvance {
		f.profile.ClientID = "withdrawn"
	}
	if err := recheck(ctx); err != nil {
		return err
	}
	f.advanceDigest = digest
	return nil
}

func (f *projectionMetadataLifecycleFixture) SealSigned(ctx context.Context, digest, _ string,
	_ *workloadobservation.ObservationOpeningVerifier, _ []workloadobservation.ObservationOutcome, recheck func(context.Context) error,
) error {
	f.trace = append(f.trace, "seal")
	if err := recheck(ctx); err != nil {
		return err
	}
	f.sealDigest = digest
	return nil
}
