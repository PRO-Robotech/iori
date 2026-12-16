// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	workloadTargetTestPeer  = "spiffe://test.example/projector/workload"
	workloadTargetOtherPeer = "spiffe://test.example/projector/other"
	workloadTargetTestID    = "workload-target-a"
)

type workloadTargetReaderFunc func(context.Context, store.Address, string, string) (*ioriv1.ControllerTarget, error)

func (f workloadTargetReaderFunc) ReadVaultWorkloadTarget(ctx context.Context, address store.Address, componentID, targetID string) (*ioriv1.ControllerTarget, error) {
	return f(ctx, address, componentID, targetID)
}

func TestWorkloadTargetClientReadsPublicTarget(t *testing.T) {
	for _, tc := range []struct{ mode, plan string }{
		{"active", "usable"}, {"pending_barrier", "usable"}, {"active", "outdated"},
	} {
		t.Run(tc.mode+"/"+tc.plan, func(t *testing.T) {
			f, query, profile := runtimeBindingFixtureFor(t)
			request := workloadTargetRequestFor(query)
			target := workloadTargetFixture(t, request)
			target.Target.Mode, target.PlanState = tc.mode, tc.plan
			if tc.mode != "active" || tc.plan != "usable" {
				target.Current = nil
			}
			var reads atomic.Int32
			handler := workloadTargetAuthority(t, f, profile, request, request.TargetID, workloadTargetReaderFunc(
				func(_ context.Context, address store.Address, componentID, targetID string) (*ioriv1.ControllerTarget, error) {
					reads.Add(1)
					if address != request.address() || componentID != request.Identity.ComponentID || targetID != request.TargetID {
						t.Error("projection authority received a different target")
					}
					return target, nil
				},
			))
			cfg := roleOwnerTestTLSClient(t, workloadTargetTestPeer, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != WorkloadTargetPath || r.Header.Get("Authorization") != "" || r.Header.Get("X-Vault-Token") != "" {
					t.Error("client used a different path or presented a bearer")
				}
				handler.ServeHTTP(w, r)
			})
			client, err := NewWorkloadTargetClient(cfg, request.InstallationID, request.VaultProfileDigest, request.Identity, request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			if found, err := client.GetTarget(t.Context(), "ien-923456789abcdefgh"); found != nil || !errors.Is(err, vaultkv.ErrInvalid) {
				t.Fatalf("client accepted a foreign environment: %v", err)
			}
			found, err := client.GetTarget(t.Context(), request.Identity.EnvironmentID)
			if err != nil || !proto.Equal(found, target) || reads.Load() != 1 {
				t.Fatalf("exact target read failed or changed values: %v, backend calls %d", err, reads.Load())
			}
		})
	}
}

func TestWorkloadTargetAuthorityRejectsUnenrolledReads(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*workloadTargetRequest)
		peer   string
		target string
		closed bool
		status int
	}{
		{name: "different peer", peer: workloadTargetOtherPeer, target: workloadTargetTestID, status: http.StatusForbidden},
		{name: "no target enrollment", status: http.StatusForbidden},
		{name: "closed dependency", closed: true, target: workloadTargetTestID, status: http.StatusNotFound},
		{name: "different installation", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.InstallationID = "foreign" }},
		{name: "different Vault profile", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.VaultProfileDigest = issuerTestDigest("foreign") }},
		{name: "different workload profile", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.Identity.ProfileDigest = issuerTestDigest("foreign") }},
		{name: "different account", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.Identity.AccountID = "other-account" }},
		{name: "different component", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.Identity.ComponentID = "other-component" }},
		{name: "different target", target: workloadTargetTestID, status: http.StatusForbidden,
			edit: func(r *workloadTargetRequest) { r.TargetID = "other-target" }},
		{name: "invalid challenge", target: workloadTargetTestID, status: http.StatusBadRequest,
			edit: func(r *workloadTargetRequest) { r.AttemptID = "invalid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, query, profile := runtimeBindingFixtureFor(t)
			request := workloadTargetRequestFor(query)
			var backend WorkloadTargetReader
			if !tc.closed {
				backend = workloadTargetReaderFunc(func(context.Context, store.Address, string, string) (*ioriv1.ControllerTarget, error) {
					t.Error("unbound request reached the target reader")
					return nil, vaultkv.ErrUnavailable
				})
			}
			handler := workloadTargetAuthority(t, f, profile, request, tc.target, backend)
			peer := tc.peer
			if peer == "" {
				peer = workloadTargetTestPeer
			}
			transport, err := newProjectionAuthorityTransport(roleOwnerTestTLSClient(t, peer, handler.ServeHTTP), WorkloadTargetPath, maxWorkloadTargetResponse)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(&request)
			}
			raw, err := projectionAuthorityJSON(request)
			if err != nil {
				t.Fatal(err)
			}
			if _, status, err := transport.PostStatus(t.Context(), raw); err != nil || status != tc.status {
				t.Fatalf("status = %d, %v, want %d", status, err, tc.status)
			}
		})
	}
}

func TestWorkloadTargetClientRequiresAuthoritativeWithdrawal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		backend   error
		cancelled bool
		want      error
	}{
		{name: "authoritative withdrawal", want: ErrWorkloadTargetWithdrawn},
		{name: "authority unavailable", backend: errors.New("registration read failed"), want: vaultkv.ErrUnavailable},
		{name: "cancelled request", cancelled: true, want: vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, query, profile := runtimeBindingFixtureFor(t)
			request := workloadTargetRequestFor(query)
			handler := workloadTargetAuthority(t, f, profile, request, request.TargetID, workloadTargetReaderFunc(
				func(context.Context, store.Address, string, string) (*ioriv1.ControllerTarget, error) {
					return nil, tc.backend
				},
			))
			cfg := roleOwnerTestTLSClient(t, workloadTargetTestPeer, handler.ServeHTTP)
			client, err := NewWorkloadTargetClient(cfg, request.InstallationID, request.VaultProfileDigest, request.Identity, request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			if target, err := client.GetTarget(ctx, request.Identity.EnvironmentID); target != nil || !errors.Is(err, tc.want) {
				t.Fatalf("target read error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestWorkloadTargetClientRejectsUnprovenReplies(t *testing.T) {
	for _, test := range []string{
		"replay", "withdrawal replay", "withdrawal with target", "wrong request digest", "foreign response address", "unknown field", "oversized response",
	} {
		t.Run(test, func(t *testing.T) {
			_, query, _ := runtimeBindingFixtureFor(t)
			enrollment := workloadTargetRequestFor(query)
			target := workloadTargetFixture(t, enrollment)
			var lock sync.Mutex
			var saved []byte
			replay := test == "replay" || test == "withdrawal replay"
			cfg := roleOwnerTestTLSClient(t, workloadTargetTestPeer, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				var request workloadTargetRequest
				if err != nil || !jwsv1.DecodeCanonical(body, &request) {
					t.Error("malformed target request")
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				reply := workloadTargetReply{Version: request.Version, AttemptID: request.AttemptID,
					RequestDigest: taggedSHA256(body), Result: workloadTargetCurrent}
				forReply := proto.CloneOf(target)
				switch test {
				case "wrong request digest":
					reply.RequestDigest = issuerTestDigest("foreign request")
				case "foreign response address":
					forReply.Target.Address.ProjectId = "foreign-project"
				}
				reply.Target, err = (proto.MarshalOptions{Deterministic: true}).Marshal(forReply)
				if err != nil {
					t.Error(err)
					http.Error(w, "bad reply", http.StatusServiceUnavailable)
					return
				}
				switch test {
				case "withdrawal replay":
					reply.Result, reply.Target = workloadTargetWithdrawn, nil
				case "withdrawal with target":
					reply.Result = workloadTargetWithdrawn
				case "unknown field":
					reply.Target = protowire.AppendTag(reply.Target, 120, protowire.VarintType)
					reply.Target = protowire.AppendVarint(reply.Target, 1)
				case "oversized response":
					reply.Target = make([]byte, maxWorkloadTargetProto+(4<<10))
				}
				raw, err := projectionAuthorityJSON(reply)
				if err != nil {
					t.Error(err)
					http.Error(w, "bad reply", http.StatusServiceUnavailable)
					return
				}
				if replay {
					lock.Lock()
					if saved == nil {
						saved = raw
					}
					raw = saved
					lock.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			})
			client, err := NewWorkloadTargetClient(cfg, enrollment.InstallationID, enrollment.VaultProfileDigest, enrollment.Identity, enrollment.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			if replay {
				first, err := client.GetTarget(t.Context(), enrollment.Identity.EnvironmentID)
				if test == "withdrawal replay" {
					if first != nil || !errors.Is(err, ErrWorkloadTargetWithdrawn) {
						t.Fatalf("first withdrawal read failed: %v", err)
					}
				} else if err != nil || !proto.Equal(first, target) {
					t.Fatalf("first target read failed: %v", err)
				}
			}
			if got, err := client.GetTarget(t.Context(), enrollment.Identity.EnvironmentID); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
				t.Fatalf("unproven reply was accepted: %v", err)
			}
		})
	}
}

func workloadTargetRequestFor(query RuntimeBindingRequest) workloadTargetRequest {
	return workloadTargetRequest{Version: projectionAuthorityVersion, InstallationID: query.InstallationID,
		VaultProfileDigest: query.VaultProfileDigest, AttemptID: query.AttemptID, Identity: query.identity(), TargetID: workloadTargetTestID}
}

func workloadTargetFixture(t *testing.T, request workloadTargetRequest) *ioriv1.ControllerTarget {
	t.Helper()
	addr := request.address()
	_, targetDigest, valid := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: request.TargetID}})
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: request.Identity.ComponentID, Kind: "worker", Image: "registry.example/worker@sha256:" + strings.Repeat("a", 64),
	}}}, spec.Version3)
	if !valid || err != nil {
		t.Fatalf("fixture target was invalid: %v", err)
	}
	const revision = 1<<53 + 3
	return &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1<<53 + 1, Revision: proto.Int64(revision),
			Address: &ioriv1.EnvironmentAddress{AccountId: addr.AccountID, ProjectId: addr.ProjectID,
				ApplicationId: addr.ApplicationID, EnvironmentId: addr.EnvironmentID}},
		PlanState: "usable", ProtectedTargetsDigest: targetDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: request.TargetID}},
		Current: &ioriv1.SpecSnapshot{Revision: revision, Spec: normalized.Spec, SpecDigest: normalized.Digest,
			NormalizationVersion: spec.Version3},
	}
}

func workloadTargetAuthority(t *testing.T, f *runtimeBindingFixture, profile Profile, request workloadTargetRequest,
	targetID string, backend WorkloadTargetReader,
) http.Handler {
	t.Helper()
	handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{workloadTargetTestPeer, workloadTargetOtherPeer}, Timeout: maxWindow,
		Projects: []RoleProject{{AccountID: request.Identity.AccountID, ProjectID: request.Identity.ProjectID}},
		WorkloadEnrollments: []RuntimeBindingEnrollment{{
			Identity: request.Identity, CallerURIs: []string{workloadTargetTestPeer}, TargetID: targetID,
		}},
		WorkloadTargets: backend,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
