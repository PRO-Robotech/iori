// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	databaseTargetTestPeer  = "spiffe://test.example/iori-proxy/database-target-reader"
	databaseTargetProofPeer = "spiffe://test.example/iori/projector-proof"
)

func TestDatabaseTargetRuntimeRouteAndPins(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	request, target := databaseTargetFixture(t, input)
	address := request.Address.storeAddress()
	var reads atomic.Int32
	cfg := nativeWorkloadRouteConfig(input)
	cfg.CallerURIs = append(cfg.CallerURIs, databaseTargetProofPeer)
	cfg.NativeWorkloads.ProofCallerURI = databaseTargetProofPeer
	cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
	cfg.NativeWorkloads.ReadDatabaseTarget = func(ctx context.Context, got store.Address) (*ioriv1.ControllerTarget, error) {
		reads.Add(1)
		if got != address {
			t.Errorf("backend received another scope: %+v", got)
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > cfg.Timeout {
			t.Error("backend read is not bounded by the listener timeout")
		}
		return target, nil
	}
	authority := f.authority(t, profile)
	handler, err := NewProjectionAuthorityHandler(authority, cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLSClient(t, databaseTargetTestPeer, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
			t.Error("protected client presented a bearer")
		}
		handler.ServeHTTP(w, r)
	})
	client, err := NewDatabaseTargetClient(transport, request.InstallationID, request.VaultProfileDigest, request.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadDatabaseTarget(t.Context(), address); err != nil || !proto.Equal(got, target) {
		t.Fatalf("exact current target read: %v, %v", got, err)
	}
	if got, err := client.ReadDatabaseTarget(t.Context(), store.Address{EnvironmentID: address.EnvironmentID}); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("partial client address reached the backend: %v, %v", got, err)
	}
	for _, path := range []string{ProjectionAuthorityPath, NativeWorkloadCatalogPath, NativeWorkloadHistoryPath,
		RuntimeBindingPath, ProjectProjectionPath, PendingProjectionPath, PublishedProjectionPath, HumanProjectionPath} {
		other, err := newProjectionAuthorityTransport(transport, path, maxRoleOwnerResponse)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := other.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != http.StatusForbidden {
			t.Fatalf("runtime peer reached %q: %d %v", path, status, err)
		}
	}
	for _, peer := range []string{workloadTargetTestPeer, workloadTargetOtherPeer, databaseTargetProofPeer,
		"spiffe://test.example/unregistered"} {
		other, err := newProjectionAuthorityTransport(roleOwnerTestTLSClient(t, peer, handler.ServeHTTP), DatabaseTargetPath, maxWorkloadTargetResponse)
		if err != nil {
			t.Fatal(err)
		}
		body, err := projectionAuthorityJSON(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := other.PostStatus(t.Context(), body); err != nil || status != http.StatusForbidden {
			t.Fatalf("peer %q reached database target: %d %v", peer, status, err)
		}
	}
	for _, tc := range []struct {
		name   string
		edit   func(*databaseTargetRequest)
		status int
	}{
		{"wrong installation", func(r *databaseTargetRequest) { r.InstallationID = "foreign" }, http.StatusForbidden},
		{"wrong Vault profile", func(r *databaseTargetRequest) { r.VaultProfileDigest = issuerTestDigest("foreign") }, http.StatusForbidden},
		{"wrong target", func(r *databaseTargetRequest) { r.TargetID = "other-target" }, http.StatusForbidden},
		{"wrong version", func(r *databaseTargetRequest) { r.Version++ }, http.StatusBadRequest},
		{"bad attempt", func(r *databaseTargetRequest) { r.AttemptID = "invalid" }, http.StatusBadRequest},
		{"nonaccount ID", func(r *databaseTargetRequest) { r.Address.AccountID = r.Address.ProjectID }, http.StatusBadRequest},
		{"nonproject ID", func(r *databaseTargetRequest) { r.Address.ProjectID = r.Address.AccountID }, http.StatusBadRequest},
		{"nonapplication ID", func(r *databaseTargetRequest) { r.Address.ApplicationID = r.Address.EnvironmentID }, http.StatusBadRequest},
		{"partial address", func(r *databaseTargetRequest) { r.Address.EnvironmentID = "" }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := request
			tc.edit(&modified)
			body, err := projectionAuthorityJSON(modified)
			if err != nil {
				t.Fatal(err)
			}
			if _, status, err := client.client.PostStatus(t.Context(), body); err != nil || status != tc.status {
				t.Fatalf("status = %d, %v, want %d", status, err, tc.status)
			}
		})
	}
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	claimedIdentity := append([]byte(`{"actor":"service_account:sva00000000000000001",`), body[1:]...)
	if _, status, err := client.client.PostStatus(t.Context(), claimedIdentity); err != nil || status != http.StatusBadRequest {
		t.Fatalf("caller-supplied authority reached backend: %d %v", status, err)
	}
	if reads.Load() != 1 {
		t.Fatalf("backend called %d times, want 1", reads.Load())
	}
	cfg.NativeWorkloads.RuntimeCallerURI = ""
	if _, err := NewProjectionAuthorityHandler(authority, cfg); err == nil {
		t.Fatal("database target callback accepted without a dedicated runtime peer")
	}
	cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
	cfg.NativeWorkloads.ReadDatabaseTarget = nil
	disabled, err := NewProjectionAuthorityHandler(authority, cfg)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := newProjectionAuthorityTransport(roleOwnerTestTLSClient(t, databaseTargetTestPeer, disabled.ServeHTTP), DatabaseTargetPath, maxWorkloadTargetResponse)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := missing.PostStatus(t.Context(), body); err != nil || status != http.StatusNotFound {
		t.Fatalf("disabled database target route: %d %v", status, err)
	}
}

func TestDatabaseTargetAuthorityConfirmsOnlyDefinitiveWithdrawal(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func(*ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error)
		want error
	}{
		{"withdrawn", func(*ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error) { return nil, nil }, ErrWorkloadTargetWithdrawn},
		{"backend unavailable", func(target *ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error) {
			return target, errors.New("private backend diagnosis")
		}, vaultkv.ErrUnavailable},
		{"another Environment", func(target *ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error) {
			target.Target.Address.EnvironmentId = "ien-923456789abcdefgh"
			return target, nil
		}, vaultkv.ErrUnavailable},
		{"another audience", func(target *ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error) {
			target.LiveWorkloadIdentity.Audience = "urn:iori:other-vault"
			return target, nil
		}, vaultkv.ErrUnavailable},
		{"expired enrollment", func(target *ioriv1.ControllerTarget) (*ioriv1.ControllerTarget, error) {
			target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
			return target, nil
		}, vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, input, profile := nativeWorkloadRouteFixture(t)
			request, target := databaseTargetFixture(t, input)
			cfg := nativeWorkloadRouteConfig(input)
			cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
			cfg.NativeWorkloads.ReadDatabaseTarget = func(context.Context, store.Address) (*ioriv1.ControllerTarget, error) {
				return tc.read(proto.CloneOf(target))
			}
			handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, databaseTargetTestPeer, handler.ServeHTTP)
			client, err := NewDatabaseTargetClient(transport, request.InstallationID, request.VaultProfileDigest, request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			address := request.Address.storeAddress()
			if got, err := client.ReadDatabaseTarget(t.Context(), address); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("read result %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestDatabaseTargetClientRejectsUnboundReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*workloadTargetReply)
	}{
		{"wrong attempt", func(r *workloadTargetReply) { r.AttemptID = "190208ba-3877-448b-a182-258cbe522263" }},
		{"wrong request digest", func(r *workloadTargetReply) { r.RequestDigest = issuerTestDigest("foreign") }},
		{"wrong version", func(r *workloadTargetReply) { r.Version++ }},
		{"withdrawal with target", func(r *workloadTargetReply) { r.Result = workloadTargetWithdrawn }},
		{"noncanonical protobuf", func(r *workloadTargetReply) {
			r.Target = protowire.AppendVarint(protowire.AppendTag(r.Target, 101, protowire.VarintType), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, input, _ := nativeWorkloadRouteFixture(t)
			request, target := databaseTargetFixture(t, input)
			encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, databaseTargetTestPeer, func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				var query databaseTargetRequest
				if err != nil || !jwsv1.DecodeCanonical(raw, &query) || !jwsv1.ValidJTI(query.AttemptID) {
					t.Error("client request has no valid challenge")
					return
				}
				reply := workloadTargetReply{Version: query.Version, AttemptID: query.AttemptID,
					RequestDigest: taggedSHA256(raw), Result: workloadTargetCurrent, Target: encoded}
				tc.edit(&reply)
				body, err := projectionAuthorityJSON(reply)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			})
			client, err := NewDatabaseTargetClient(transport, request.InstallationID, request.VaultProfileDigest, request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.ReadDatabaseTarget(t.Context(), request.Address.storeAddress()); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatalf("unbound response accepted: %v %v", got, err)
			}
		})
	}
}

func TestDatabaseTargetCanonicalContent(t *testing.T) {
	_, input, _ := nativeWorkloadRouteFixture(t)
	request, target := databaseTargetFixture(t, input)
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *ioriv1.ControllerTarget)
	}{
		{"account", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Target.Address.AccountId = "acc00000000000000002" }},
		{"project", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Target.Address.ProjectId = "prj00000000000000002" }},
		{"application", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.Target.Address.ApplicationId = "iap-923456789abcdefgh"
		}},
		{"generation", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Target.Generation++ }},
		{"revision", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Target.Revision = nil }},
		{"pending", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Target.Mode = "pending_barrier" }},
		{"outdated", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.PlanState = "outdated" }},
		{"missing snapshot", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Current = nil }},
		{"unexpected snapshot revision", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Current.Revision++ }},
		{"wrong spec digest", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.Current.SpecDigest = issuerTestDigest("foreign") }},
		{"wrong fingerprint", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.Current.ComponentFingerprints[0].Fingerprint = issuerTestDigest("foreign")
		}},
		{"wrong target ID", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.ProtectedTargets[0].TargetId = "foreign" }},
		{"wrong inventory digest", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.ProtectedTargetsDigest = issuerTestDigest("foreign") }},
		{"extra target", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.ProtectedTargets = append(v.ProtectedTargets, &ioriv1.FenceTarget{Kind: "routes", TargetId: "foreign"})
		}},
		{"route retirement", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.RouteRetirements = []*ioriv1.RouteRetirement{{RemovedAtRevision: 1}}
		}},
		{"workload retirement", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{ComponentId: "old", ComponentKind: "worker", RemovedAtRevision: 1}}
		}},
		{"more retirements", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.MoreWorkloadRetirements = true }},
		{"policy missing", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.TrustedBuildState = nil }},
		{"policy transition open", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.TrustedBuildState.TransitionOpen = proto.Bool(true) }},
		{"policy epoch", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.TrustedBuildState.Generation++ }},
		{"identity missing", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity = nil }},
		{"invalid service account", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.ServiceAccountId = "account" }},
		{"invalid client", func(_ *testing.T, v *ioriv1.ControllerTarget) { v.LiveWorkloadIdentity.ClientId = "client" }},
		{"identity expired", func(_ *testing.T, v *ioriv1.ControllerTarget) {
			v.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}},
		{"commercial route", func(t *testing.T, v *ioriv1.ControllerTarget) {
			toDatabaseTargetWeb(v.Current.Spec.Components[0])
			v.Current.Spec.Components[0].Route = &ioriv1.ExternalRef{Id: "route-id", Version: "1"}
			normalizeDatabaseTargetFixture(t, v)
		}},
		{"extra component", func(t *testing.T, v *ioriv1.ControllerTarget) {
			extra := proto.CloneOf(v.Current.Spec.Components[0])
			extra.ComponentId = "extra"
			v.Current.Spec.Components = append(v.Current.Spec.Components, extra)
			normalizeDatabaseTargetFixture(t, v)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := proto.CloneOf(target)
			tc.edit(t, modified)
			encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(modified)
			if err != nil || decodeDatabaseTarget(encoded, request) != nil {
				t.Fatalf("invalid target accepted, marshal error %v", err)
			}
		})
	}
	toDatabaseTargetWeb(target.Current.Spec.Components[0])
	normalizeDatabaseTargetFixture(t, target)
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(target)
	if err != nil || !proto.Equal(decodeDatabaseTarget(encoded, request), target) {
		t.Fatalf("valid web deployment denied: %v", err)
	}
}

func databaseTargetFixture(t *testing.T, input RuntimeBindingRequest) (databaseTargetRequest, *ioriv1.ControllerTarget) {
	t.Helper()
	workloadRequest := workloadTargetRequestFor(input)
	address := workloadRequest.address()
	request := databaseTargetRequest{
		Version: projectionAuthorityVersion, InstallationID: input.InstallationID, VaultProfileDigest: input.VaultProfileDigest,
		TargetID: workloadRequest.TargetID, AttemptID: workloadRequest.AttemptID,
		Address: databaseTargetAddress{
			NativeWorkloadApplication: NativeWorkloadApplication{
				AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
			},
			EnvironmentID: address.EnvironmentID,
		},
	}
	target := workloadTargetFixture(t, workloadRequest)
	target.Target.Generation = 1
	target.TrustedBuildState = &ioriv1.TrustedBuildState{
		Mode: "base", AssignmentGeneration: 1, RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false),
	}
	target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
		ClusterId: input.Scope.ClusterID, ServiceAccountId: strings.TrimPrefix(input.SubjectID, "service_account:"),
		ClientId: input.ClientID, Audience: nativeWorkloadTestAudience, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}
	target.Current.Spec.SchemaVersion = "2"
	target.Current.Spec.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "db", Class: spec.DatabaseClassPostgresSmall}}
	target.Current.NormalizationVersion = spec.Version4
	normalizeDatabaseTargetFixture(t, target)
	return request, target
}

func normalizeDatabaseTargetFixture(t *testing.T, target *ioriv1.ControllerTarget) {
	t.Helper()
	current := target.Current
	normalized, err := spec.NormalizeV1(current.Spec, current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	current.Spec, current.SpecDigest = normalized.Spec, normalized.Digest
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.GetComponents() {
		id := component.GetComponentId()
		current.ComponentFingerprints = append(current.ComponentFingerprints, &ioriv1.ComponentFingerprint{
			ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id],
		})
	}
}

func toDatabaseTargetWeb(component *ioriv1.ComponentSpec) {
	component.Kind = "web"
	component.ContainerPort = proto.Int32(8080)
	component.ReadinessProbe = &ioriv1.Probe{Port: 8080, Path: "/healthz"}
}

func TestQualificationCallerCanOnlyReadDatabaseTarget(t *testing.T) {
	const capture = "spiffe://test.example/cnpg/qualification"
	f, input, profile := nativeWorkloadRouteFixture(t)
	request, target := databaseTargetFixture(t, input)
	cfg := nativeWorkloadRouteConfig(input)
	routes := cfg.NativeWorkloads
	routes.RuntimeCallerURI = databaseTargetTestPeer
	var calls atomic.Int32
	routes.ReadDatabaseTarget = func(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
		calls.Add(1)
		if address != request.Address.storeAddress() {
			t.Error("qualification read a different installation scope")
		}
		return target, nil
	}
	authority := f.authority(t, profile)
	for _, peer := range []string{"bad", databaseTargetTestPeer, routes.CallerURI, workloadTargetOtherPeer} {
		routes.QualificationCallerURI = peer
		if _, err := NewProjectionAuthorityHandler(authority, cfg); err == nil {
			t.Fatalf("accepted invalid or reserved qualification caller %q", peer)
		}
	}
	routes.QualificationCallerURI = capture
	handler, err := NewProjectionAuthorityHandler(authority, cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLSClient(t, capture, handler.ServeHTTP)
	client, err := NewDatabaseTargetClient(transport, request.InstallationID, request.VaultProfileDigest, request.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := client.ReadDatabaseTarget(t.Context(), request.Address.storeAddress()); err != nil || !proto.Equal(got, target) {
		t.Fatalf("qualification target: %v %v", got, err)
	}
	for _, path := range []string{WorkloadTargetPath, ProjectionAuthorityPath, NativeWorkloadCatalogPath,
		NativeWorkloadHistoryPath, RuntimeBindingPath, ProjectProjectionPath, PendingProjectionPath, PublishedProjectionPath, HumanProjectionPath} {
		other, err := newProjectionAuthorityTransport(transport, path, maxRoleOwnerResponse)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := other.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != http.StatusForbidden {
			t.Fatalf("qualification caller reached %q: %d %v", path, status, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("unexpected target reads %d", calls.Load())
	}
	routes.ReadDatabaseTarget = nil
	if _, err := NewProjectionAuthorityHandler(authority, cfg); err == nil {
		t.Fatal("enrolled a qualification reader without database target support")
	}
}
