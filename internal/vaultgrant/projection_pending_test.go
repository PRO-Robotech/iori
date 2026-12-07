// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestPendingProjectionDiscoveryUsesEnrolledReconciler(t *testing.T) {
	const reconcilerURI, proofURI = "spiffe://test.example/projector/reconcile", "spiffe://test.example/projector/proof"
	for _, tc := range []struct {
		name, clientURI string
		edit            func(*PendingProjectionRequest, *pendingProjectionFixture)
		candidateCount  int
		wantError       bool
		wantReads       int32
	}{
		{"write and recover", reconcilerURI, nil, 2, false, 1},
		{"empty WAL snapshot", reconcilerURI, func(_ *PendingProjectionRequest, f *pendingProjectionFixture) {
			f.snapshot = []store.VaultPendingProjectionIntent{}
		}, 0, false, 1},
		{"proof peer", proofURI, nil, 0, true, 0},
		{"neighbor Environment", reconcilerURI, func(q *PendingProjectionRequest, _ *pendingProjectionFixture) {
			q.Scope.EnvironmentID = "ien-023456789abcdefgh"
		}, 0, true, 0},
		{"neighbor account", reconcilerURI, func(q *PendingProjectionRequest, _ *pendingProjectionFixture) {
			q.Scope.AccountID = "other-account"
		}, 0, true, 0},
		{"uninstalled primary client", reconcilerURI, func(q *PendingProjectionRequest, _ *pendingProjectionFixture) {
			q.Scope.PrimaryClientID = "other-client"
		}, 0, true, 0},
		{"different subject", reconcilerURI, func(q *PendingProjectionRequest, _ *pendingProjectionFixture) {
			q.Scope.SubjectID = "user:other"
		}, 0, true, 0},
		{"WAL unavailable", reconcilerURI, func(_ *PendingProjectionRequest, f *pendingProjectionFixture) {
			f.err = store.ErrWALUnavailable
		}, 0, true, 1},
		{"overflow", reconcilerURI, func(_ *PendingProjectionRequest, f *pendingProjectionFixture) {
			f.snapshot = make([]store.VaultPendingProjectionIntent, store.MaxPendingVaultProjectionIntents+1)
		}, 0, true, 1},
		{"contradictory row", reconcilerURI, func(_ *PendingProjectionRequest, f *pendingProjectionFixture) {
			f.snapshot[0].Actor.SubjectID = "user:other"
		}, 0, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, profile, grant := newProjectionAuthorityFixture(t)
			exact, _ := f.setup(t, profile, grant)
			scope := ProjectionIntentEnrollment{AccountID: exact.Scope.AccountID, ProjectID: exact.Scope.ProjectID,
				ApplicationID: exact.Scope.ApplicationID, EnvironmentID: exact.Scope.EnvironmentID,
				SubjectID: exact.Scope.SubjectID, PrimaryClientID: "portal"}
			query := PendingProjectionRequest{InstallationID: exact.InstallationID, ProfileDigest: exact.ProfileDigest,
				AttemptID: exact.AttemptID, Scope: scope}
			address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
				ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
			actor := store.Creator{SubjectID: scope.SubjectID, SubjectKind: "user", ClientID: scope.PrimaryClientID}
			pending := &pendingProjectionFixture{t: t, address: address, actor: actor, snapshot: []store.VaultPendingProjectionIntent{{
				Address: address, Actor: actor, Kind: "config", ItemID: exact.Scope.ResourceID, IntentID: scopeTestOp, Action: "create", Version: 1,
			}}}
			if tc.edit != nil {
				tc.edit(&query, pending)
			}
			authority, err := NewProjectionAuthority(ProjectionAuthorityConfig{Profile: profile, ModelRevision: "12",
				ModelDigest: issuerTestDigest("model"), ClientBindings: map[string]string{"portal": "vault-portal"},
				PendingIntents: pending}, f, f, f)
			if err != nil {
				t.Fatal(err)
			}
			cfg := ProjectionAuthorityHandlerConfig{
				CallerURIs: []string{proofURI, reconcilerURI}, ReconcilerURIs: []string{reconcilerURI},
				Projects: []RoleProject{{AccountID: address.AccountID, ProjectID: address.ProjectID}}, Timeout: maxWindow,
				PendingEnrollments: []ProjectionIntentEnrollment{scope},
			}
			handler, err := NewProjectionAuthorityHandler(authority, cfg)
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, tc.clientURI, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" || r.URL.Path != PendingProjectionPath {
					t.Error("pending discovery sent an unexpected path or credential")
				}
				handler.ServeHTTP(w, r)
			})
			client, err := NewPendingProjectionClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			candidates, err := client.ReadPendingCandidates(t.Context(), query)
			if tc.wantError {
				if candidates != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
					t.Fatalf("untrusted discovery returned %v, %v", candidates, err)
				}
			} else if err != nil || len(candidates) != tc.candidateCount || !query.MatchesCandidates(candidates) {
				t.Fatalf("incomplete discovery returned %v, %v", candidates, err)
			}
			for _, candidate := range candidates {
				if candidate.ClientID != "vault-portal" || candidate.IntentID != scopeTestOp ||
					candidate.RPC != ioriv1.ConfigService_Create_FullMethodName || candidate.ResourceVersion != "1" {
					t.Fatalf("selector was not derived from the persisted intent: %+v", candidate)
				}
			}
			if pending.reads.Load() != tc.wantReads || len(f.checks) != 0 {
				t.Fatal("discovery read outside its store scope or ran the exact IAM candidate check")
			}
		})
	}
}

type pendingProjectionFixture struct {
	t        *testing.T
	address  store.Address
	actor    store.Creator
	snapshot []store.VaultPendingProjectionIntent
	err      error
	reads    atomic.Int32
}

func (f *pendingProjectionFixture) ReadVaultPendingProjectionIntents(_ context.Context, address store.Address, actor store.Creator) ([]store.VaultPendingProjectionIntent, error) {
	f.reads.Add(1)
	if address != f.address || actor != f.actor {
		f.t.Error("pending discovery queried a different subject or Environment")
	}
	return f.snapshot, f.err
}
