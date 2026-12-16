// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestWorkloadFenceOwnerMTLS(t *testing.T) {
	const installation = "test-installation"
	const caller = "spiffe://d6.test/reader/fence"
	const commandPeer = "spiffe://d6.test/reader/installed-deployment"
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
	readers := []WorkloadPlanPeer{{PeerURI: caller,
		Scopes: []WorkloadOwnerScope{{AccountID: key.Address.AccountID, ProjectID: key.Address.ProjectID,
			TargetIDs: []string{key.TargetID}}}}}
	commandReads := &InstalledDeploymentReadConfig{ControllerID: "controller", ComponentID: "worker",
		Readers: []WorkloadPlanPeer{{PeerURI: commandPeer, Scopes: readers[0].Scopes}}}
	handler, err := NewWorkloadFenceOwnerWithReads(readers, owner, time.Second, nil, commandReads)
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
	if err != nil || first.InventoryDigest == "" || first.MeasuredAt.IsZero() || first.ReadAt.Before(first.MeasuredAt) ||
		first.WorkloadIdentity != (workloadfence.WorkloadIdentity{}) {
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
	commandEnvelope := envelope
	commandEnvelope.Scope.SpecRevision = 1
	digest := report.ProtectedTargetsDigest
	image := "registry.example/app@" + digest
	selector := installedDeploymentSelector{OwnerID: key.OwnerID, ControllerID: "controller", ComponentID: "worker", ClusterID: object.ClusterID,
		NamespaceUID: object.NamespaceUID, DeploymentName: object.Name, DeploymentUID: object.UID, Replicas: 1,
		LaunchPlanDigest: digest, ProfileDigest: digest, DeclaredImage: image, ManifestReference: image}
	commandEnvelope.Items = []wireItem{{ItemID: "command-1", Target: target, Kind: installedDeploymentKind, Selector: selector}}
	commandRaw := workloadTestBody(t, commandEnvelope)
	for _, tc := range []struct {
		name string
		body []byte
		peer string
		want int
	}{
		{"missing explicit zero revision", bytes.Replace(raw, []byte(`,"specRevision":"0"`), nil, 1), caller, http.StatusBadRequest},
		{"foreign application in same project", bytes.Replace(raw, []byte(key.Address.ApplicationID), []byte("iap-00000000000000002"), 1), caller, http.StatusForbidden},
		{"other trusted certificate", raw, "spiffe://d6.test/reader/other", http.StatusForbidden},
		{"command peer cannot read fences", raw, commandPeer, http.StatusForbidden},
		{"fence peer cannot read commands", commandRaw, caller, http.StatusForbidden},
		{"command peer can request its exact scope", commandRaw, commandPeer, http.StatusOK},
		{"command peer cannot name a foreign controller", bytes.Replace(commandRaw, []byte(`"controller"`), []byte(`"foreign"`), 1), commandPeer, http.StatusForbidden},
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

type passiveFenceJournal func(context.Context, workloadfence.Key, string) (workloadfence.Snapshot, error)

func (f passiveFenceJournal) Read(ctx context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
	return f(ctx, key, command)
}

func TestInstallationFenceFindsDeploymentFromJournal(t *testing.T) {
	const installation = "test-installation"
	const caller = "spiffe://d6.test/reader/acl"
	const systemAccount = "acc00000000000000001"
	const controller = "controller"
	plan, target := workloadPlanTestQuery(t)
	address := store.Address{AccountID: "acc00000000000000002", ProjectID: "project",
		ApplicationID: "iap-00000000000000002", EnvironmentID: "ien-00000000000000002"}
	second := store.Address{AccountID: "acc00000000000000003", ProjectID: "project",
		ApplicationID: "iap-00000000000000003", EnvironmentID: "ien-00000000000000003"}
	unverified := second
	unverified.EnvironmentID = "ien-00000000000000004"
	objects := map[store.Address]workloadfence.Object{
		address: {ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "namespace-a",
			Name: address.EnvironmentID, UID: "deployment-a"},
		second: {ClusterID: "cluster", Namespace: second.AccountID, NamespaceUID: "namespace-b",
			Name: second.EnvironmentID, UID: "deployment-b"},
		unverified: {ClusterID: "cluster", Namespace: unverified.AccountID, NamespaceUID: "namespace-b",
			Name: unverified.EnvironmentID, UID: "deployment-c"},
	}
	serviceAccounts := map[store.Address]string{address: "sa-a", second: "sa-b"}
	pair := workloadfence.Pair{Generation: plan.Scope.AssignmentGeneration, Revision: plan.Scope.SpecRevision,
		TargetsDigest: plan.Scope.ProtectedTargetsDigest}
	now := time.Now().UTC()
	var databaseReads, kubernetesReads int
	var alterFence func(int, *workloadfence.Fence)
	journal := passiveFenceJournal(func(_ context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
		databaseReads++
		if key.InstallationID != installation || key.OwnerID != target.TargetID || key.TargetID != target.TargetID || command != "" {
			t.Fatalf("unexpected journal read: %+v %q", key, command)
		}
		snapshot := workloadfence.Snapshot{ReadAt: now}
		object, found := objects[key.Address]
		if found {
			snapshot.Fence = &workloadfence.Fence{Key: key, Pair: pair, Object: object, Sequence: 2, Epoch: 1,
				ControllerIdentity: controller, Gate: "gate", LastCommand: "none", State: workloadfence.Open,
				InstalledAt: now.Add(-time.Minute), BarrierExpiresAt: now.Add(time.Minute), BarrierDigest: pair.TargetsDigest}
			if alterFence != nil {
				alterFence(databaseReads, snapshot.Fence)
			}
		}
		return snapshot, nil
	})
	reader, err := workloadfence.NewInstallationOpenFenceReader(installation, target.TargetID, controller, "cluster", systemAccount,
		journal, func(_ context.Context, key workloadfence.Key, object workloadfence.Object) (workloadfence.ObjectState, error) {
			kubernetesReads++
			if object != objects[key.Address] {
				t.Fatalf("Kubernetes discovery lost WAL object binding: %+v", object)
			}
			return workloadfence.ObjectState{Object: object, ResourceVersion: "4", Gate: "gate", Command: "none",
				ServiceAccountUID: serviceAccounts[key.Address]}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewInstallationOpenWorkloadFenceHandler([]string{caller}, reader, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	unknown := second
	unknown.ApplicationID = address.ApplicationID
	system := address
	system.AccountID = systemAccount
	badTarget := target
	badTarget.TargetID = "foreign-target"
	for _, tc := range []struct {
		name, install, peer string
		address             store.Address
		target              store.FenceTarget
		code                int
		result              string
		walReads, kubeReads int
		alter               func(int, *workloadfence.Fence)
	}{
		{"first application after startup", installation, caller, address, target, 200, "confirmed", 2, 1, nil},
		{"second account without config change", installation, caller, second, target, 200, "confirmed", 2, 1, nil},
		{"native read missing ServiceAccount evidence", installation, caller, unverified, target, 200, "unavailable", 1, 1, nil},
		{"unregistered address", installation, caller, unknown, target, 200, "unavailable", 1, 0, nil},
		{"system account", installation, caller, system, target, 403, "", 0, 0, nil},
		{"foreign installation", "other-installation", caller, address, target, 403, "", 0, 0, nil},
		{"foreign target", installation, caller, address, badTarget, 403, "", 0, 0, nil},
		{"other trusted client", installation, "spiffe://d6.test/reader/other", address, target, 403, "", 0, 0, nil},
		{"pending mutation", installation, caller, address, target, 200, "unavailable", 1, 0,
			func(_ int, fence *workloadfence.Fence) { fence.Pending = &workloadfence.Command{} }},
		{"foreign journal object", installation, caller, address, target, 200, "unavailable", 1, 0,
			func(_ int, fence *workloadfence.Fence) { fence.Object = objects[second] }},
		{"controller moved", installation, caller, address, target, 200, "unavailable", 1, 0,
			func(_ int, fence *workloadfence.Fence) { fence.ControllerIdentity = "other-controller" }},
		{"sequence advanced during read", installation, caller, address, target, 200, "unavailable", 2, 1,
			func(reads int, fence *workloadfence.Fence) {
				if reads == 2 {
					fence.Sequence++
				}
			}},
		{"Deployment lifetime changed during read", installation, caller, address, target, 200, "unavailable", 2, 1,
			func(reads int, fence *workloadfence.Fence) {
				if reads == 2 {
					fence.Object.UID = "different-deployment"
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			databaseReads, kubernetesReads = 0, 0
			alterFence = tc.alter
			report := plan.Scope
			report.Address = tc.address
			scope, err := newWireFenceScope(tc.install, report)
			if err != nil {
				t.Fatal(err)
			}
			packet := wireRequest{Version: 1, RequestID: "install-read", Scope: scope,
				Items: []wireItem{{ItemID: "fence", Target: tc.target, Kind: "fence", Selector: struct{}{}}}}
			request := httptest.NewRequest(http.MethodPost, workloadReadbackPath, bytes.NewReader(workloadTestBody(t, packet)))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = workloadTestVerifiedPeer(t, ca, tc.peer)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.code || databaseReads != tc.walReads || kubernetesReads != tc.kubeReads {
				t.Fatalf("HTTP %d with WAL/Kubernetes reads %d/%d: %s", response.Code, databaseReads, kubernetesReads, response.Body)
			}
			if tc.result != "" {
				var decoded wireResponse
				if err := decodeObject(response.Body.Bytes(), &decoded); err != nil || len(decoded.Results) != 1 ||
					string(decoded.Results[0].Result) != tc.result {
					t.Fatalf("unexpected fence result %s (%v)", response.Body, err)
				}
				result := decoded.Results[0]
				if tc.result != string(statusevidence.Confirmed) {
					if result.Value != nil {
						t.Fatalf("unconfirmed fence included identity evidence: %s", response.Body)
					}
					return
				}
				object := objects[tc.address]
				want := workloadfence.WorkloadIdentity{ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID,
					DeploymentUID: object.UID, ServiceAccountUID: serviceAccounts[tc.address]}
				observation, err := decodeOpenWorkloadFence(t.Context(), result, scope, now)
				if err != nil || observation.WorkloadIdentity != want {
					t.Fatalf("identity = %+v, want %+v: %v", observation.WorkloadIdentity, want, err)
				}
			}
		})
	}
}

func TestPinnedWorkloadRetirementReadback(t *testing.T) {
	const installation = "test-installation"
	const fencePeer = "spiffe://d6.test/reader/fence"
	const retirementPeer = "spiffe://d6.test/reader/retirement"
	const controller = "assigned-controller"
	plan, target := workloadPlanTestQuery(t)
	plan.Scope.SpecRevision = 4
	scope, err := newWireScope(installation, plan.Scope)
	if err != nil {
		t.Fatal(err)
	}
	key := workloadfence.Key{InstallationID: installation, OwnerID: "effect-owner",
		Address: plan.Scope.Address, TargetID: target.TargetID}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: key.Address.AccountID,
		NamespaceUID: "namespace-uid", Name: "deployment", UID: "deployment-uid"}
	pair := workloadfence.Pair{Generation: plan.Scope.AssignmentGeneration, Revision: plan.Scope.SpecRevision,
		TargetsDigest: plan.Scope.ProtectedTargetsDigest}
	physical := workloadfence.ObjectState{Object: object, ResourceVersion: "40", Gate: "signed-open", Command: "committed-drain"}
	now := time.Now().UTC()
	fence := workloadfence.Fence{Key: key, Pair: pair, Object: object, Sequence: 40, Epoch: 1, Gate: physical.Gate,
		LastCommand: physical.Command, ControllerIdentity: controller, State: workloadfence.Open, InstalledAt: now.Add(-time.Minute),
		BarrierExpiresAt: now.Add(-time.Second), BarrierDigest: plan.Scope.ProtectedTargetsDigest}
	change, digest, err := workloadfence.NormalizeChange(workloadfence.WorkloadChange{Retire: true})
	if err != nil {
		t.Fatal(err)
	}
	committed := pair
	committed.Revision = 2
	episode := store.WorkloadRetirement{ComponentID: "old-web", ComponentKind: "web", RemovedAtRevision: 2}
	mock := &retirementFenceOwnerFixture{fenceOwnerFixture: fenceOwnerFixture{fence: fence, physical: physical},
		command: workloadfence.Command{ID: "drain", ControllerIdentity: controller, ComponentID: episode.ComponentID,
			Pair: committed, State: workloadfence.Committed, ChangeDigest: digest, Outcome: &physical,
			Patch: workloadfence.Patch{Before: physical, Command: physical.Command, Workload: &change}}, episode: episode}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofs := []fenceproof.Scope{{Kind: "workloads", TargetID: key.TargetID, Mechanism: "fenced_at_owner"}}
	signer, err := fenceproof.NewSigner(installation, "fixture-owner", "key", private, proofs)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewVerifier(installation, []fenceproof.TrustedKey{{Issuer: "fixture-owner",
		KeyID: "key", PublicKey: public, Scopes: proofs}})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := workloadfence.NewOwner(key, object, mock, retirementFenceOwnerBackend{mock}, mock,
		workloadfence.BarrierTrust{Signer: signer, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	peers := func(uri string) []WorkloadPlanPeer {
		return []WorkloadPlanPeer{{PeerURI: uri, Scopes: []WorkloadOwnerScope{{AccountID: key.Address.AccountID,
			ProjectID: key.Address.ProjectID, TargetIDs: []string{key.TargetID}}}}}
	}
	config := &WorkloadRetirementReadConfig{Readers: peers(retirementPeer), ControllerID: controller, ComponentID: episode.ComponentID}
	if _, err := NewWorkloadFenceOwnerWithRetirements(peers(fencePeer), owner, time.Second, config); err == nil {
		t.Fatal("retirement enabled without an independent runtime authority")
	}
	selector := retiredWorkloadSelector{ComponentID: episode.ComponentID, ComponentKind: episode.ComponentKind,
		RemovedAtRevision: decimal(episode.RemovedAtRevision), SnapshotID: "placement-1"}
	ca := newTransportTestCA(t)
	const runtimeClientURI = "spiffe://d6.test/reader/retirement-runtime"
	var runtimeFault atomic.Value
	var runtimeReads atomic.Int32
	runtimeFault.Store("")
	runtime := ownerConfigForTest(t, ca, "retirement-runtime", func(w http.ResponseWriter, r *http.Request) {
		runtimeReads.Add(1)
		var request retirementRuntimeRequest
		if r.Method != http.MethodPost || r.URL.RequestURI() != retirementRuntimePath ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], runtimeClientURI) || json.NewDecoder(r.Body).Decode(&request) != nil {
			t.Error("invalid retirement runtime transport or request")
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		want := retirementRuntimeRequest{Version: 1, RequestID: request.RequestID, Scope: scope, Target: target,
			Selector: selector, Slot: retiredWorkloadSlotIdentity{TargetID: target.TargetID,
				ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID}, CommandID: mock.command.ID}
		if request.Selector.RemovedAtRevision == decimal(pair.Revision) {
			want.Selector.RemovedAtRevision = decimal(pair.Revision)
		}
		if request != want || !wireIDPattern.MatchString(request.RequestID) {
			t.Errorf("runtime request %+v, want %+v", request, want)
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		measured := time.Now().UTC()
		proof := retirementRuntimeProof{Request: request, Result: statusevidence.Confirmed,
			MeasuredAt: timestamp{measured}, ReadAt: timestamp{measured}}
		switch runtimeFault.Load().(string) {
		case "unreachable":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		case "uncertain":
			proof.Result = statusevidence.Unavailable
		case "different command":
			proof.Request.CommandID = "other"
		case "different deployment":
			proof.Request.Slot.DeploymentUID = "different"
		case "different snapshot":
			proof.Request.Selector.SnapshotID = "different"
		case "different generation":
			proof.Request.Scope.AssignmentGeneration++
		case "different request":
			proof.Request.RequestID = "other"
		case "stale measurement":
			proof.MeasuredAt.Time = measured.Add(-10 * time.Second)
		case "clock in the future":
			proof.ReadAt.Time = measured.Add(10 * time.Second)
		case "fence changed during runtime read":
			mock.sequenceDelta.Store(1)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(proof); err != nil {
			t.Errorf("runtime proof: %v", err)
		}
	})
	config.Runtime, err = NewWorkloadRetirementRuntimeClient(ownerhttp.Config{
		Origin: runtime.Origin, PeerURI: runtime.PeerURI, RootCAs: runtime.RootCAs,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", runtimeClientURI),
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewWorkloadFenceOwnerWithRetirements(peers(fencePeer), owner, time.Second, config)
	if err != nil {
		t.Fatal(err)
	}
	fenceOnly, err := NewWorkloadFenceOwner(peers(fencePeer), owner, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server := ownerConfigForTest(t, ca, "drain", handler.ServeHTTP)
	client, err := NewWorkloadPlanClient(WorkloadPlanConfig{InstallationID: installation, Target: target, Owner: ownerhttp.Config{
		Origin: server.Origin, PeerURI: server.PeerURI, RootCAs: server.RootCAs,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", retirementPeer),
	}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(selector retiredWorkloadSelector) wireResult {
		t.Helper()
		result, err := client.readItem(t.Context(), scope, statusevidence.KindRetiredWorkload, selector)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := read(selector)
	if result.Result != statusevidence.Confirmed || result.Value == nil || result.Value.SnapshotID != selector.SnapshotID ||
		result.Value.MeasuredAt.Before(now) || result.Value.ReadAt.Before(result.Value.MeasuredAt.Time) {
		t.Fatalf("unconfirmed retirement over mTLS: %+v", result)
	}
	var data retiredWorkloadData
	slot := retiredWorkloadSlotData{TargetID: target.TargetID, ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID,
		DeploymentUID: object.UID, Disposition: "drained"}
	coverage, err := workloadRetirementCoverageDigest([]retiredWorkloadSlotData{slot})
	if err != nil || decodeObject(result.Value.Data, &data) != nil || data.ComponentID != episode.ComponentID ||
		data.ComponentKind != episode.ComponentKind || data.RemovedAtRevision != selector.RemovedAtRevision ||
		data.InstalledFence == nil || data.InstalledFence.Generation != scope.AssignmentGeneration || data.InstalledFence.Revision == nil ||
		*data.InstalledFence.Revision != scope.SpecRevision || len(data.Slots) != 1 || data.Slots[0] != slot || data.CoverageDigest != coverage {
		t.Fatalf("wrong pinned slot evidence: %s; coverage error: %v", result.Value.Data, err)
	}
	if mock.drainReads.Load() != 1 || mock.episodeReads.Load() != 2 || runtimeReads.Load() != 1 {
		t.Fatal("expected Kubernetes drain and independent runtime confirmation for the current episode")
	}

	for _, tc := range []struct {
		name string
		edit func(*retiredWorkloadSelector)
	}{
		{"wrong kind", func(s *retiredWorkloadSelector) { s.ComponentKind = "worker" }},
		{"different removal", func(s *retiredWorkloadSelector) { s.RemovedAtRevision++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := selector
			tc.edit(&changed)
			if result := read(changed); result.Result != statusevidence.Unavailable || result.Value != nil {
				t.Fatalf("unexpected retirement evidence: %+v", result)
			}
		})
	}
	if mock.drainReads.Load() != 1 {
		t.Fatal("unconfirmed retirements triggered Kubernetes inventory")
	}
	t.Run("a later removal can reuse the last committed drain", func(t *testing.T) {
		// Revision 3 could reintroduce the component without installing it.
		// The second removal at revision 4 then has the same command marker.
		later := selector
		later.RemovedAtRevision = decimal(pair.Revision)
		if result := read(later); result.Result != statusevidence.Confirmed || result.Value == nil {
			t.Fatalf("fresh two-source proof could not confirm the later removal: %+v", result)
		}
	})
	for _, fault := range []string{"unreachable", "uncertain", "different command", "different deployment", "different snapshot",
		"different generation", "different request", "stale measurement", "clock in the future", "fence changed during runtime read"} {
		t.Run(fault, func(t *testing.T) {
			runtimeFault.Store(fault)
			if result := read(selector); result.Result != statusevidence.Unavailable || result.Value != nil {
				t.Fatalf("retirement reported without a fresh, exact runtime proof: %+v", result)
			}
		})
	}
	runtimeFault.Store("")
	mock.sequenceDelta.Store(0)
	mock.failDrain.Store(true)
	before := runtimeReads.Load()
	if result := read(selector); result.Result != statusevidence.Unavailable || result.Value != nil {
		t.Fatalf("retirement reported despite failed native drain: %+v", result)
	}
	if runtimeReads.Load() != before {
		t.Fatal("unexpected runtime verification without a Kubernetes drain")
	}

	envelope := wireRequest{Version: 1, RequestID: "request-1", Scope: scope,
		Items: []wireItem{{ItemID: "retirement-1", Target: target, Kind: statusevidence.KindRetiredWorkload, Selector: selector}}}
	raw := string(workloadTestBody(t, envelope))
	fenceEnvelope := envelope
	fenceEnvelope.Items = []wireItem{{ItemID: "fence-1", Target: target, Kind: "fence", Selector: struct{}{}}}
	fenceRaw := string(workloadTestBody(t, fenceEnvelope))
	for _, tc := range []struct {
		name    string
		handler http.Handler
		body    string
		peer    string
		want    int
	}{
		{"fence credential lacks retirement scope", handler, raw, fencePeer, http.StatusForbidden},
		{"no implicit retirement authorization", fenceOnly, raw, fencePeer, http.StatusForbidden},
		{"retirement credential lacks fence scope", handler, fenceRaw, retirementPeer, http.StatusForbidden},
		{"other verified certificate", handler, raw, "spiffe://d6.test/reader/other", http.StatusForbidden},
		{"foreign application", handler, strings.Replace(raw, key.Address.ApplicationID, "iap-00000000000000002", 1), retirementPeer, http.StatusForbidden},
		{"foreign target", handler, strings.Replace(raw, target.TargetID, "other-workload-target", 1), retirementPeer, http.StatusForbidden},
		{"foreign component", handler, strings.Replace(raw, episode.ComponentID, "other-component", 1), retirementPeer, http.StatusForbidden},
		{"noncanonical revision", handler, strings.Replace(raw, `"removedAtRevision":"2"`, `"removedAtRevision":"02"`, 1), retirementPeer, http.StatusBadRequest},
		{"unknown kind", handler, strings.Replace(raw, `"componentKind":"web"`, `"componentKind":"job"`, 1), retirementPeer, http.StatusBadRequest},
		{"missing snapshot", handler, strings.Replace(raw, `,"placementSnapshotId":"placement-1"`, "", 1), retirementPeer, http.StatusBadRequest},
		{"duplicate selector field", handler, strings.Replace(raw, `"componentKind":"web"`, `"componentKind":"web","componentKind":"worker"`, 1), retirementPeer, http.StatusBadRequest},
		{"oversized request", handler, raw + strings.Repeat(" ", maxOwnerBodyBytes), retirementPeer, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, workloadReadbackPath, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = workloadTestVerifiedPeer(t, ca, tc.peer)
			recorder := httptest.NewRecorder()
			tc.handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.want {
				t.Fatalf("HTTP %d, want %d: %s", recorder.Code, tc.want, recorder.Body)
			}
		})
	}
}

type retirementFenceOwnerFixture struct {
	fenceOwnerFixture
	command                  workloadfence.Command
	episode                  store.WorkloadRetirement
	drainReads, episodeReads atomic.Int32
	failDrain                atomic.Bool
	sequenceDelta            atomic.Int64
}

func (f *retirementFenceOwnerFixture) Read(_ context.Context, _ workloadfence.Key, _ string) (workloadfence.Snapshot, error) {
	fence := f.fence
	fence.Sequence += f.sequenceDelta.Load()
	return workloadfence.Snapshot{Fence: &fence, ReadAt: time.Now().UTC()}, nil
}

func (f *retirementFenceOwnerFixture) LatestCommitted(_ context.Context, key workloadfence.Key, sequence int64) (*workloadfence.Command, error) {
	if key != f.fence.Key || sequence != f.fence.Sequence {
		return nil, workloadfence.ErrStale
	}
	return &f.command, nil
}

func (f *retirementFenceOwnerFixture) AuthorizeRetirement(_ context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller string, episode store.WorkloadRetirement) error {
	f.episodeReads.Add(1)
	later := f.episode
	later.RemovedAtRevision = pair.Revision
	if key != f.fence.Key || pair != f.fence.Pair || controller != f.fence.ControllerIdentity || (episode != f.episode && episode != later) {
		return workloadfence.ErrDenied
	}
	return nil
}

type retirementFenceOwnerBackend struct{ *retirementFenceOwnerFixture }

func (f retirementFenceOwnerBackend) Read(context.Context) (workloadfence.ObjectState, error) {
	return f.physical, nil
}

func (f retirementFenceOwnerBackend) ReadDrain(_ context.Context, expected workloadfence.ObjectState) (workloadfence.ObjectState, error) {
	f.drainReads.Add(1)
	if expected != f.physical || f.failDrain.Load() {
		return workloadfence.ObjectState{}, workloadfence.ErrUnavailable
	}
	return f.physical, nil
}

func (retirementFenceOwnerBackend) Apply(context.Context, workloadfence.Patch) error {
	return workloadfence.ErrDenied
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

func (fenceOwnerFixture) AuthorizeBaseAdmission(context.Context, workloadfence.Key, workloadfence.Pair, string) (workloadfence.BaseAdmission, error) {
	return workloadfence.BaseAdmission{}, workloadfence.ErrDenied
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
