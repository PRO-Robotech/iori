//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func testAssignmentControllerAccountRuntime(t *testing.T, base map[string]any, apiTLS *tls.Config, clientPeer, apiPeer, bearer string, installationProjects bool) {
	t.Helper()
	const ownerPeer = "spiffe://iori.example/owners/initial-workload"
	const targetID = "initial-workload"
	config := maps.Clone(base)
	delete(config, "coldStart")
	config["stateDirectory"] = protectedFixtureDir(t)
	iori := maps.Clone(config["iori"].(map[string]any))
	config["iori"] = iori
	address := &ioriv1.EnvironmentAddress{
		AccountId: iori["accountId"].(string), ProjectId: "prj0123456789abcdefg",
		ApplicationId: "iap-00000000000000001", EnvironmentId: "ien-00000000000000001",
	}
	if installationProjects {
		address.AccountId = "personal-account"
	}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: targetID}})
	if !ok {
		t.Fatal("invalid fixture target")
	}
	api := &accountDiscoveryFixture{target: &ioriv1.ControllerTarget{
		Target:    &ioriv1.ControllerTargetSummary{Address: address, Generation: 1, Mode: "pending_barrier"},
		PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: targetID}}, ProtectedTargetsDigest: digest,
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: 1, RequiredPlatforms: []string{"linux/amd64"}},
	}}
	listener := effectTestListener(t)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(apiTLS)), grpc.UnaryInterceptor(func(ctx context.Context,
		req any, _ *grpc.UnaryServerInfo, handle grpc.UnaryHandler) (any, error) {
		connection, ok := peer.FromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing fixture peer")
		}
		identity, ok := connection.AuthInfo.(credentials.TLSInfo)
		md, _ := metadata.FromIncomingContext(ctx)
		if !ok || len(identity.State.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(identity.State.PeerCertificates[0], clientPeer) ||
			!slices.Equal(md.Get("authorization"), []string{"Bearer " + bearer}) {
			return nil, status.Error(codes.Unauthenticated, "unexpected controller identity")
		}
		return handle(ctx, req)
	}))
	ioriv1.RegisterInternalControllerServiceServer(server, api)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	connection := iori["connection"].(ReadOwner)
	connection.Origin, connection.PeerURI = "https://"+listener.Addr().String(), apiPeer
	iori["connection"] = connection

	directory := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, directory)
	serverIdentity, err := effectTestCertificate(t, directory, ca, key, "owner-server", ownerPeer, x509.ExtKeyUsageServerAuth, 1).Load()
	if err != nil {
		t.Fatal(err)
	}
	ownerClient := effectTestCertificate(t, directory, ca, key, "owner-client", "spiffe://iori.example/controller/owner",
		x509.ExtKeyUsageClientAuth, 2)
	var ownerCalls atomic.Int32
	owner := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ownerCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	owner.TLS = &tls.Config{Certificates: serverIdentity.Certificates, ClientCAs: serverIdentity.RootCAs,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	owner.StartTLS()
	t.Cleanup(owner.Close)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config["proofs"] = AssignmentProof{Audience: "effect-proof", Keys: []ProofKey[FenceScope]{{
		Issuer: "workload-owner", KeyID: "v1", PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		Scopes: []FenceScope{{Kind: "workloads", TargetID: targetID, Mechanism: "fenced_at_owner"}},
	}}}
	config["accountTemplate"] = assignmentControllerAccountTemplate{InstallationProjects: installationProjects, Owners: []assignmentControllerOwner{{
		Kind: "workloads", TargetID: targetID, WorkloadComponentID: "web",
		Control: ReadOwner{Origin: owner.URL, PeerURI: ownerPeer, TLS: ownerClient},
	}}}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := OpenAssignmentController(t.Context(), writeFile(t, directory, "account-controller.json", raw, 0400), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	if runtime.Interval != time.Second {
		t.Fatalf("enrolled Account runtime interval = %v", runtime.Interval)
	}

	pollOnce := func(wantEvents int, wantDiscovery codes.Code) []assignmentcontroller.Event {
		t.Helper()
		var events []assignmentcontroller.Event
		var observations int
		err := runtime.Poll(t.Context(), func(event assignmentcontroller.Event) { events = append(events, event) }, func(err error) {
			observations++
			if status.Code(err) != wantDiscovery {
				t.Errorf("discovery = %v, want %s", err, wantDiscovery)
			}
		})
		if err != nil || observations != 1 || len(events) != wantEvents {
			t.Fatalf("poll discovery observations=%d, events=%+v, error=%v", observations, events, err)
		}
		return events
	}
	pollOnce(0, codes.OK)
	if api.projectLists.Load() != 1 || api.targetLists.Load() != 0 || api.exactReads.Load() != 0 || ownerCalls.Load() != 0 {
		t.Fatal("the initial empty Account did not remain an idle, successful discovery")
	}

	api.projectVisible.Store(true)
	api.targetVisible.Store(true)
	var expectedOwnerCalls int32 = 1
	withdrawnDiscovery := codes.OK
	if installationProjects {
		expectedOwnerCalls, withdrawnDiscovery = 0, codes.NotFound
		pollOnce(0, codes.OK)
		if api.exactReads.Load() != 1 || ownerCalls.Load() != 0 {
			t.Fatal("the empty foreign assignment did not stop after its exact API read")
		}
	} else {
		event := pollOnce(1, codes.OK)[0]
		if event.Address.EnvironmentID != address.GetEnvironmentId() || event.Generation != 1 || event.Revision != 0 ||
			event.Err == nil || ownerCalls.Load() != 1 {
			t.Fatalf("first pending target did not reach its pinned owner: %+v, owner calls=%d", event, ownerCalls.Load())
		}
	}
	api.targetVisible.Store(false)
	event := pollOnce(1, withdrawnDiscovery)[0]
	if status.Code(event.Err) != codes.NotFound || ownerCalls.Load() != expectedOwnerCalls || api.targetLists.Load() != 2 {
		t.Fatalf("exact target access withdrawal did not stop owner calls: %+v", event)
	}
	api.projectVisible.Store(false)
	pollOnce(0, codes.OK)
	if api.projectLists.Load() != 4 || api.targetLists.Load() != 2 || ownerCalls.Load() != expectedOwnerCalls {
		t.Fatal("a revoked Project remained in the next discovery walk")
	}
}

type accountDiscoveryFixture struct {
	ioriv1.UnimplementedInternalControllerServiceServer
	target                                *ioriv1.ControllerTarget
	projectVisible, targetVisible         atomic.Bool
	projectLists, targetLists, exactReads atomic.Int32
}

func (f *accountDiscoveryFixture) ListAssignedProjects(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
	f.projectLists.Add(1)
	page := new(ioriv1.ListAssignedProjectsResponse)
	if f.projectVisible.Load() {
		page.ProjectIds = []string{f.target.GetTarget().GetAddress().GetProjectId()}
	}
	return page, nil
}

func (f *accountDiscoveryFixture) ListTargets(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	f.targetLists.Add(1)
	if !f.projectVisible.Load() || request.GetProjectId() != f.target.GetTarget().GetAddress().GetProjectId() {
		return nil, status.Error(codes.NotFound, "no visible Project")
	}
	// Keep the candidate visible here to exercise revocation after listing.
	return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{f.target.GetTarget()}}, nil
}

func (f *accountDiscoveryFixture) GetTarget(_ context.Context, request *ioriv1.GetTargetRequest) (*ioriv1.ControllerTarget, error) {
	f.exactReads.Add(1)
	if !f.targetVisible.Load() || request.GetEnvironmentId() != f.target.GetTarget().GetAddress().GetEnvironmentId() {
		return nil, status.Error(codes.NotFound, "no visible Environment")
	}
	return f.target, nil
}
