// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestWorkloadFenceOwnerMTLS(t *testing.T) {
	const installation = "test-installation"
	const caller = "spiffe://d6.test/reader/fence"
	planQuery, target := workloadPlanTestQuery(t)
	planQuery.Scope.SpecRevision = 0
	report := planQuery.Scope
	key := workloadfence.Key{InstallationID: installation, OwnerID: "workload-owner",
		Address: report.Address, TargetID: target.TargetID}
	pair := workloadfence.Pair{Generation: report.AssignmentGeneration, Revision: report.SpecRevision,
		TargetsDigest: report.ProtectedTargetsDigest}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: key.Address.AccountID,
		NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	state := workloadfence.ObjectState{Object: object, ResourceVersion: "4", Gate: "test-open", Command: "none"}
	now := time.Now().UTC()
	fence := workloadfence.Fence{Key: key, Pair: pair, Object: object, Sequence: 4, Epoch: 1,
		Gate: state.Gate, LastCommand: state.Command, State: workloadfence.Open,
		InstalledAt: now.Add(-time.Minute), BarrierExpiresAt: now.Add(-time.Second), BarrierDigest: report.ProtectedTargetsDigest}
	mock := fenceOwnerFixture{fence: fence, physical: state}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []fenceproof.Scope{{Kind: "workloads", TargetID: key.TargetID, Mechanism: "fenced_at_owner"}}
	signer, err := fenceproof.NewSigner(installation, "fixture-owner", "key", private, scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier(installation, []fenceproof.TrustedKey{{Issuer: "fixture-owner", KeyID: "key", PublicKey: public, Scopes: scopes}})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := workloadfence.NewOwner(key, object, mock, fenceOwnerBackend{mock}, mock,
		workloadfence.BarrierTrust{Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewWorkloadFenceOwner([]WorkloadPlanPeer{{PeerURI: caller,
		Scopes: []WorkloadOwnerScope{{AccountID: key.Address.AccountID, ProjectID: key.Address.ProjectID,
			TargetIDs: []string{key.TargetID}}}}}, owner, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	server := ownerConfigForTest(t, ca, "journal", handler.ServeHTTP)
	config := WorkloadPlanConfig{InstallationID: installation, Target: target, Owner: ownerhttp.Config{
		Origin: server.Origin, PeerURI: server.PeerURI, RootCAs: server.RootCAs,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", caller),
	}}
	client, err := NewWorkloadFenceClient(config)
	if err != nil {
		t.Fatal(err)
	}
	query := WorkloadFenceQuery{InstallationID: installation, Scope: report, Target: target}
	first, err := client.ReadWorkloadFence(t.Context(), query)
	if err != nil || first.InventoryDigest == "" || first.MeasuredAt.IsZero() || first.ReadAt.Before(first.MeasuredAt) {
		t.Fatalf("fence over mTLS: %+v, %v", first, err)
	}
	next, err := client.ReadWorkloadFence(t.Context(), query)
	if err != nil || first.InventoryDigest != next.InventoryDigest || first.SnapshotID == next.SnapshotID {
		t.Fatalf("inventory stability or measurement identity: %+v, %v", next, err)
	}

	scope, err := newWireFenceScope(installation, report)
	if err != nil {
		t.Fatal(err)
	}
	envelope := wireRequest{Version: 1, RequestID: "request-1", Scope: scope,
		Items: []wireItem{{ItemID: "fence-1", Target: target, Kind: "fence", Selector: struct{}{}}}}
	raw := workloadTestBody(t, envelope)
	for _, tc := range []struct {
		name string
		body []byte
		peer string
		want int
	}{
		{"missing explicit zero revision", bytes.Replace(raw, []byte(`,"specRevision":"0"`), nil, 1), caller, http.StatusBadRequest},
		{"foreign application in same project", bytes.Replace(raw, []byte(key.Address.ApplicationID), []byte("iap-00000000000000002"), 1), caller, http.StatusForbidden},
		{"other trusted certificate", raw, "spiffe://d6.test/reader/other", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, workloadReadbackPath, bytes.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = workloadTestVerifiedPeer(t, ca, tc.peer)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.want {
				t.Fatalf("HTTP %d, want %d: %s", recorder.Code, tc.want, recorder.Body)
			}
		})
	}
}

type fenceOwnerFixture struct {
	fence    workloadfence.Fence
	physical workloadfence.ObjectState
}

func (f fenceOwnerFixture) Read(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error) {
	return workloadfence.Snapshot{Fence: &f.fence, ReadAt: time.Now().UTC()}, nil
}

func (fenceOwnerFixture) CompareAndSwap(context.Context, int64, workloadfence.Fence, *workloadfence.Command) (workloadfence.Snapshot, error) {
	return workloadfence.Snapshot{}, workloadfence.ErrDenied
}

func (fenceOwnerFixture) LatestCommitted(context.Context, workloadfence.Key, int64) (*workloadfence.Command, error) {
	return nil, workloadfence.ErrUnavailable
}

func (fenceOwnerFixture) AuthorizeGate(context.Context, workloadfence.GateAction, workloadfence.Key, workloadfence.Pair, string) error {
	return nil
}

func (fenceOwnerFixture) LoadChange(context.Context, workloadfence.Key, workloadfence.WorkRequest) (workloadfence.WorkloadChange, error) {
	return workloadfence.WorkloadChange{}, workloadfence.ErrDenied
}

type fenceOwnerBackend struct{ fenceOwnerFixture }

func (f fenceOwnerBackend) Read(context.Context) (workloadfence.ObjectState, error) {
	return f.physical, nil
}

func (fenceOwnerBackend) Apply(context.Context, workloadfence.Patch) error {
	return workloadfence.ErrDenied
}
