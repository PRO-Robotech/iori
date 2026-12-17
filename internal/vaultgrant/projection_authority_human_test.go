// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestHumanCandidateCombinesOnlyAuthorizedSameSourceMutation(t *testing.T) {
	const staticPeer = "spiffe://test/static-projection"
	for _, tc := range []struct {
		name        string
		peer        string
		purpose     vaultkv.Purpose
		subject     string
		editRequest func(*ProjectionCandidateRequest)
		editSource  func(*humanCandidateSourceFixture)
		splitSource bool
		status      int
		result      string
		reads       []string
	}{
		{name: "human reconciler write", peer: projectReconcilerURI, status: 200, result: projectionAuthorityEligible,
			reads: []string{"combined", "model", "IAM", "intent"}},
		{name: "human proof recover", peer: projectProofURI, purpose: vaultkv.PurposeRecover, status: 200, result: projectionAuthorityEligible,
			reads: []string{"combined", "model", "IAM", "intent"}},
		{name: "different source", peer: projectProofURI, splitSource: true, status: 200, result: projectionAuthorityEligible,
			reads: []string{"roster", "intent", "model", "IAM", "intent"}},
		{name: "ordinary human read", peer: projectProofURI, purpose: vaultkv.PurposeRead, status: 200, result: projectionAuthorityEligible,
			reads: []string{"roster", "item", "model", "IAM", "IAM", "item"}},
		{name: "static peer", peer: staticPeer, status: 200, result: projectionAuthorityEligible,
			reads: []string{"intent", "model", "IAM", "intent"}},
		{name: "service account", peer: projectProofURI, status: 200, result: projectionAuthorityEligible,
			subject: "service_account:automation",
			editSource: func(f *humanCandidateSourceFixture) {
				f.intent.Pending.Actor.SubjectKind = "service_account"
			},
			reads: []string{"intent", "model", "IAM", "intent"}},
		{name: "outside peer allowlist", peer: "spiffe://test/unapproved", status: 403},
		{name: "wrong profile", peer: projectProofURI, status: 403,
			editRequest: func(q *ProjectionCandidateRequest) { q.ProfileDigest = issuerTestDigest("foreign") }},
		{name: "wrong client", peer: projectProofURI, status: 403,
			editRequest: func(q *ProjectionCandidateRequest) { q.Scope.ClientID = "other-vault" }},
		{name: "malformed intent keeps roster admission", peer: projectProofURI, status: 400,
			editRequest: func(q *ProjectionCandidateRequest) { q.Scope.IntentID = "bad" }, reads: []string{"roster"}},
		{name: "absent roster", peer: projectProofURI, status: 403,
			editSource: func(f *humanCandidateSourceFixture) { f.scopes = nil }, reads: []string{"combined"}},
		{name: "WAL unavailable for missing roster", peer: projectProofURI, status: 503,
			editSource: func(f *humanCandidateSourceFixture) {
				f.scopes = nil
				f.combinedError = store.ErrWALUnavailable
			}, reads: []string{"combined"}},
		{name: "WAL unavailable for present intent", peer: projectProofURI, status: 503,
			editSource: func(f *humanCandidateSourceFixture) { f.combinedError = store.ErrWALUnavailable }, reads: []string{"combined"}},
		{name: "absent intent for enrolled scope", peer: projectProofURI, status: 200, result: projectionAuthorityDenied,
			editSource: func(f *humanCandidateSourceFixture) { f.combinedError = store.ErrNotFound }, reads: []string{"combined"}},
		{name: "different pending actor", peer: projectProofURI, status: 200, result: projectionAuthorityDenied,
			editSource: func(f *humanCandidateSourceFixture) { f.intent.Pending.Actor.SubjectID = "user:neighbor" }, reads: []string{"combined"}},
		{name: "IAM denies confirmed intent", peer: projectProofURI, status: 200, result: projectionAuthorityDenied,
			editSource: func(f *humanCandidateSourceFixture) { f.denyRelation = "v_createconfig" },
			reads:      []string{"combined", "model", "IAM"}},
		{name: "intent closed during IAM", peer: projectProofURI, status: 200, result: projectionAuthorityDenied,
			editSource: func(f *humanCandidateSourceFixture) {
				f.duringCheck = func() { f.intent.State = store.VaultIntentClosed }
			}, reads: []string{"combined", "model", "IAM", "intent"}},
		{name: "second WAL check fails", peer: projectProofURI, status: 503,
			editSource: func(f *humanCandidateSourceFixture) {
				f.duringCheck = func() { f.readError = store.ErrWALUnavailable }
			}, reads: []string{"combined", "model", "IAM", "intent"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, profile, grant := newProjectionAuthorityFixture(t)
			if tc.purpose != vaultkv.PurposeRead {
				grant.Access.RPC = ioriv1.ConfigService_Create_FullMethodName
				grant.Target.Version, grant.Access.IntentID = 1, scopeTestOp
				grant.Purpose = vaultkv.PurposeWrite
				if tc.purpose == vaultkv.PurposeRecover {
					grant.Purpose = tc.purpose
				}
				grant.Operation = scopeOperation(grant.Purpose)
				marker, err := vaultkv.MarkerName(projectionFixtureNonce)
				if err != nil {
					t.Fatal(err)
				}
				grant.MarkerDigest = taggedSHA256([]byte(marker))
			}
			if tc.subject != "" {
				grant.Access.Actor.SubjectID = tc.subject
			}
			input, expected := base.setup(t, profile, grant)
			var reads []string
			source := &humanCandidateSourceFixture{projectionAuthorityFixture: base, reads: &reads,
				humanProjectionFixture: humanProjectionFixture{scopes: []store.VaultHumanProjectionScope{
					{Address: base.item.Address, SubjectID: input.Scope.SubjectID},
				}}}
			if tc.editSource != nil {
				tc.editSource(source)
			}
			if tc.editRequest != nil {
				tc.editRequest(&input)
			}
			roster := source
			if tc.splitSource {
				separate := *source
				roster = &separate
			}
			authority := base.authority(t, profile)
			authority.store, authority.model, authority.subjects = source, source, source
			authority.humanProjection = roster
			authority.pending, authority.published = &pendingProjectionFixture{}, &publishedProjectionFixture{}
			handler, err := NewProjectionAuthorityHandler(authority, ProjectionAuthorityHandlerConfig{
				CallerURIs: []string{projectReconcilerURI, projectProofURI, staticPeer},
				Projects:   []RoleProject{{AccountID: input.Scope.AccountID, ProjectID: input.Scope.ProjectID}},
				Timeout:    maxWindow,
				HumanProjection: &HumanProjectionEnrollment{
					CallerURI: projectReconcilerURI, ProofCallerURI: projectProofURI, PrimaryClientID: "portal",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := projectionAuthorityJSON(projectionAuthorityRequest{Version: projectionAuthorityVersion, ProjectionCandidateRequest: input})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, ProjectionAuthorityPath, bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = humanCandidatePeerState(t, tc.peer)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status || !slices.Equal(reads, tc.reads) {
				t.Fatalf("status and reads = %d, %v, want %d, %v", response.Code, reads, tc.status, tc.reads)
			}
			if tc.status != http.StatusOK {
				return
			}
			var reply projectionAuthorityReply
			if !jwsv1.DecodeCanonical(response.Body.Bytes(), &reply) || reply.Result != tc.result ||
				reply.AttemptID != input.AttemptID || reply.RequestDigest != taggedSHA256(raw) {
				t.Fatalf("unexpected reply %s", response.Body)
			}
			if tc.result == projectionAuthorityEligible && (reply.Candidate == nil || *reply.Candidate != expected) ||
				tc.result == projectionAuthorityDenied && reply.Candidate != nil {
				t.Fatalf("unexpected candidate %+v", reply.Candidate)
			}
		})
	}
}

type humanCandidateSourceFixture struct {
	*projectionAuthorityFixture
	humanProjectionFixture
	reads         *[]string
	combinedError error
}

func (f *humanCandidateSourceFixture) ReadVaultHumanProjectionScope(ctx context.Context, primary string, scope store.VaultHumanProjectionScope) (bool, error) {
	*f.reads = append(*f.reads, "roster")
	return f.humanProjectionFixture.ReadVaultHumanProjectionScope(ctx, primary, scope)
}

func (f *humanCandidateSourceFixture) ReadVaultHumanProjectionGrantIntent(ctx context.Context, primary string, scope store.VaultHumanProjectionScope,
	kind, itemID, intentID string,
) (store.VaultGrantIntent, error) {
	*f.reads = append(*f.reads, "combined")
	selector := f.request.Scope
	if primary != "portal" || scope.Address != f.item.Address || scope.SubjectID != selector.SubjectID ||
		kind != selector.Kind || itemID != selector.ResourceID || intentID != selector.IntentID {
		f.t.Fatal("combined read used different coordinates")
	}
	if f.combinedError != nil {
		return store.VaultGrantIntent{}, f.combinedError
	}
	if !slices.Contains(f.scopes, scope) {
		return store.VaultGrantIntent{}, store.ErrVaultHumanProjectionScopeNotEnrolled
	}
	return f.projectionAuthorityFixture.ReadVaultGrantIntent(ctx, scope.Address, kind, itemID, intentID)
}

func (f *humanCandidateSourceFixture) ReadVaultGrantIntent(ctx context.Context, address store.Address, kind, itemID, intentID string) (store.VaultGrantIntent, error) {
	*f.reads = append(*f.reads, "intent")
	return f.projectionAuthorityFixture.ReadVaultGrantIntent(ctx, address, kind, itemID, intentID)
}

func (f *humanCandidateSourceFixture) ReadVaultGrantItem(ctx context.Context, address store.Address, kind, itemID string, version int64) (*store.VaultItem, error) {
	*f.reads = append(*f.reads, "item")
	return f.projectionAuthorityFixture.ReadVaultGrantItem(ctx, address, kind, itemID, version)
}

func (f *humanCandidateSourceFixture) CheckRegistration(ctx context.Context, q RegistrationQuery) (RegistrationFact, error) {
	*f.reads = append(*f.reads, "model")
	return f.projectionAuthorityFixture.CheckRegistration(ctx, q)
}

func (f *humanCandidateSourceFixture) CheckSubject(ctx context.Context, subject, object, relation string) (bool, error) {
	*f.reads = append(*f.reads, "IAM")
	return f.projectionAuthorityFixture.CheckSubject(ctx, subject, object, relation)
}

func humanCandidatePeerState(t *testing.T, peer string) *tls.ConnectionState {
	t.Helper()
	uri, err := url.Parse(peer)
	if err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(peer)}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san}}}
	return &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
}
