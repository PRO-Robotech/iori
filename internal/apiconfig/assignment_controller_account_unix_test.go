//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

func testAssignmentControllerAccountRuntime(t *testing.T, base map[string]any, apiTLS *tls.Config, clientPeer, apiPeer, bearer string, installationProjects bool) {
	t.Helper()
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

	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config["proofs"] = AssignmentProof{Audience: "effect-proof", Keys: []ProofKey[FenceScope]{{
		Issuer: "workload-owner", KeyID: "v1", PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		Scopes: []FenceScope{{Kind: "workloads", TargetID: targetID, Mechanism: "fenced_at_owner"}},
	}}}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var cfg assignmentControllerConfig
	if err := decodeStrictJSON(raw, &cfg, "assignment controller configuration"); err != nil {
		t.Fatal(err)
	}
	trust, pin, err := loadControllerEndpoint(cfg.Iori.Connection, cfg.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	credential, closeCredential, err := cfg.Iori.openCredential(cfg.InstallationID, pin.ClientURI)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeCredential)
	transport := controllerclient.Config{Origin: trust.Origin, PeerURI: trust.PeerURI,
		RootCAs: trust.RootCAs, ClientCertificate: trust.ClientCertificate, Timeout: cfg.Timeout.Value(),
		Credential: credential, ControllerID: cfg.Iori.ControllerID, AccountID: cfg.Iori.AccountID, PrivateAudience: cfg.Iori.PrivateAudience}
	reader, err := controllerclient.OpenAccountReader(transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	reporter, err := controllerclient.OpenReporter(transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reporter.Close() })
	journal, err := assignmentcontroller.OpenJournal(cfg.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	verifier, err := cfg.Proofs.load()
	if err != nil {
		t.Fatal(err)
	}
	owner := new(accountDiscoveryLocalOwner)
	scope := ownercontrol.Scope{InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
		Address: fenceproof.Address{AccountID: cfg.Iori.AccountID}, Target: store.FenceTarget{Kind: "workloads", TargetID: targetID}}
	template := assignmentcontroller.Enrollment{
		Address: scope.Address, Binding: "sha256:" + strings.Repeat("a", 64),
		Owners: []assignmentcontroller.Owner{{Scope: scope, Transport: owner, OrdinaryWorkloadComponentID: "web"}},
	}
	var controller *assignmentcontroller.Controller
	if installationProjects {
		controller, err = assignmentcontroller.NewForInstallation(reader, reporter, journal, verifier, template)
	} else {
		controller, err = assignmentcontroller.NewForAccount(reader, reporter, journal, verifier, template)
	}
	if err != nil {
		t.Fatal(err)
	}

	pollOnce := func(wantEvents int, wantDiscovery codes.Code) []assignmentcontroller.Event {
		t.Helper()
		var events []assignmentcontroller.Event
		var observations int
		controller.PollWithDiscovery(t.Context(), func(event assignmentcontroller.Event) { events = append(events, event) }, func(err error) {
			observations++
			if status.Code(err) != wantDiscovery {
				t.Errorf("discovery = %v, want %s", err, wantDiscovery)
			}
		})
		if observations != 1 || len(events) != wantEvents {
			t.Fatalf("poll discovery observations=%d, events=%+v", observations, events)
		}
		return events
	}
	pollOnce(0, codes.OK)
	if api.projectLists.Load() != 1 || api.targetLists.Load() != 0 || api.exactReads.Load() != 0 || owner.calls != 0 {
		t.Fatal("the initial empty Account did not remain an idle, successful discovery")
	}

	api.projectVisible.Store(true)
	api.targetVisible.Store(true)
	expectedOwnerCalls := 1
	withdrawnDiscovery := codes.OK
	if installationProjects {
		expectedOwnerCalls, withdrawnDiscovery = 0, codes.NotFound
		pollOnce(0, codes.OK)
		if api.exactReads.Load() != 1 || owner.calls != 0 {
			t.Fatal("the empty foreign assignment did not stop after its exact API read")
		}
	} else {
		event := pollOnce(1, codes.OK)[0]
		if event.Address.EnvironmentID != address.GetEnvironmentId() || event.Generation != 1 || event.Revision != 0 ||
			event.Err == nil || owner.calls != 1 {
			t.Fatalf("first pending target did not reach its enrolled owner: %+v, owner calls=%d", event, owner.calls)
		}
	}
	api.targetVisible.Store(false)
	event := pollOnce(1, withdrawnDiscovery)[0]
	if status.Code(event.Err) != codes.NotFound || owner.calls != expectedOwnerCalls || api.targetLists.Load() != 2 {
		t.Fatalf("exact target access withdrawal did not stop owner calls: %+v", event)
	}
	api.projectVisible.Store(false)
	pollOnce(0, codes.OK)
	if api.projectLists.Load() != 4 || api.targetLists.Load() != 2 || owner.calls != expectedOwnerCalls {
		t.Fatal("a revoked Project remained in the next discovery walk")
	}
}

type accountDiscoveryLocalOwner struct{ calls int }

func (o *accountDiscoveryLocalOwner) PostStatus(context.Context, []byte) ([]byte, int, error) {
	o.calls++
	return nil, http.StatusServiceUnavailable, nil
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
