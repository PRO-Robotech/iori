// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeWorkloadCatalogBindsPeerPageAndChallenge(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	candidate := NativeWorkloadCandidate{Identity: input.identity(), DeploymentUID: "190208ba-3877-448b-a182-258cbe522263",
		Generation: 1<<53 + 1, Revision: 1<<53 + 3}
	first := NativeWorkloadPage{Candidates: []NativeWorkloadCandidate{candidate}, NextProjectID: candidate.Identity.ProjectID}
	var visits atomic.Int32
	cfg := nativeWorkloadRouteConfig(input)
	cfg.NativeWorkloads.List = func(_ context.Context, after string) (NativeWorkloadPage, error) {
		visits.Add(1)
		if after == "" {
			return first, nil
		}
		if after != first.NextProjectID {
			t.Errorf("catalog received a different resume position %q", after)
		}
		return NativeWorkloadPage{NextProjectID: "prj123456789abcdefgh"}, nil
	}
	handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLSClient(t, workloadTargetTestPeer, handler.ServeHTTP)
	client, err := NewNativeWorkloadCatalogClient(transport, input.InstallationID, input.VaultProfileDigest)
	if err != nil {
		t.Fatal(err)
	}
	page, err := client.ReadNativeWorkloads(t.Context(), "")
	if err != nil || page.NextProjectID != first.NextProjectID || !slices.Equal(page.Candidates, first.Candidates) {
		t.Fatalf("catalog candidate widths or cursor changed: %+v, %v", page, err)
	}
	page, err = client.ReadNativeWorkloads(t.Context(), page.NextProjectID)
	if err != nil || page.Candidates == nil || len(page.Candidates) != 0 || page.NextProjectID != "prj123456789abcdefgh" {
		t.Fatalf("empty page lost its cursor: %+v, %v", page, err)
	}
	for _, path := range []string{ProjectionAuthorityPath, PendingProjectionPath, PublishedProjectionPath, ProjectProjectionPath} {
		other, err := newProjectionAuthorityTransport(transport, path, maxRoleOwnerResponse)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := other.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != http.StatusForbidden {
			t.Fatalf("native peer reached %q: %d %v", path, status, err)
		}
	}
	for _, attempt := range []struct{ peer, installation, digest string }{
		{workloadTargetOtherPeer, input.InstallationID, input.VaultProfileDigest},
		{workloadTargetTestPeer, "different-installation", input.VaultProfileDigest},
		{workloadTargetTestPeer, input.InstallationID, issuerTestDigest("different Vault profile")},
	} {
		client, err := NewNativeWorkloadCatalogClient(roleOwnerTestTLSClient(t, attempt.peer, handler.ServeHTTP), attempt.installation, attempt.digest)
		if err != nil {
			t.Fatal(err)
		}
		if page, err := client.ReadNativeWorkloads(t.Context(), ""); page.Candidates != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
			t.Fatalf("wrong peer or installation received candidates: %+v %v", page, err)
		}
	}
	if visits.Load() != 2 {
		t.Fatalf("unregistered peer or scope reached the catalog: %d reads", visits.Load())
	}
}

func TestNativeWorkloadCatalogRejectsAReplayedPage(t *testing.T) {
	_, input, _ := nativeWorkloadRouteFixture(t)
	var mu sync.Mutex
	var previous []byte
	transport := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var request nativeWorkloadCatalogRequest
		if err != nil || !jwsv1.DecodeCanonical(body, &request) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if previous == nil {
			previous, err = projectionAuthorityJSON(nativeWorkloadCatalogReply{
				Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(body),
				NativeWorkloadPage: NativeWorkloadPage{Candidates: []NativeWorkloadCandidate{}},
			})
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(previous)
	})
	client, err := NewNativeWorkloadCatalogClient(transport, input.InstallationID, input.VaultProfileDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadNativeWorkloads(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadNativeWorkloads(t.Context(), ""); !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("accepted an earlier response: %v", err)
	}
}

func TestNativeWorkloadCatalogValidatesTheWholeProjectPage(t *testing.T) {
	_, input, _ := nativeWorkloadRouteFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*NativeWorkloadPage)
	}{
		{"project changed", func(p *NativeWorkloadPage) { p.Candidates[1].Identity.ProjectID = "prj123456789abcdefgh" }},
		{"account changed", func(p *NativeWorkloadPage) { p.Candidates[1].Identity.AccountID = "acc123456789abcdefgh" }},
		{"namespace lifetime changed", func(p *NativeWorkloadPage) {
			p.Candidates[1].Identity.NamespaceUID = "190208ba-3877-448b-a182-258cbe522260"
		}},
		{"environment order", func(p *NativeWorkloadPage) { p.Candidates[0], p.Candidates[1] = p.Candidates[1], p.Candidates[0] }},
		{"invalid deployment UID", func(p *NativeWorkloadPage) { p.Candidates[0].DeploymentUID = "not-a-uid" }},
		{"duplicate deployment UID", func(p *NativeWorkloadPage) { p.Candidates[1].DeploymentUID = p.Candidates[0].DeploymentUID }},
		{"invalid namespace UID", func(p *NativeWorkloadPage) { p.Candidates[0].Identity.NamespaceUID = "wrong-namespace" }},
		{"invalid client ID", func(p *NativeWorkloadPage) { p.Candidates[0].Identity.ClientID = "static-client" }},
		{"zero revision", func(p *NativeWorkloadPage) { p.Candidates[0].Revision = 0 }},
		{"cursor skips a project", func(p *NativeWorkloadPage) { p.NextProjectID = "prj123456789abcdefgh" }},
		{"too many candidates", func(p *NativeWorkloadPage) { p.Candidates = slices.Repeat(p.Candidates, 21) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := NativeWorkloadCandidate{Identity: input.identity(), DeploymentUID: "190208ba-3877-448b-a182-258cbe522263",
				Generation: 1, Revision: 2}
			second := first
			second.Identity.EnvironmentID, second.DeploymentUID = "ien-223456789abcdefgh", "190208ba-3877-448b-a182-258cbe522264"
			page := NativeWorkloadPage{Candidates: []NativeWorkloadCandidate{first, second}, NextProjectID: first.Identity.ProjectID}
			if !page.valid("", nil) {
				t.Fatal("invalid fixture page")
			}
			tc.edit(&page)
			if page.valid("", nil) {
				t.Fatal("accepted an invalid page")
			}
		})
	}
}

func TestNativeWorkloadRoutesRequireDedicatedPeerAndEnrollmentReader(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*ProjectionAuthorityHandlerConfig)
	}{
		{"no enrollment source", func(c *ProjectionAuthorityHandlerConfig) {
			c.NativeWorkloadAudience, c.NativeWorkloadEnrollments = "", nil
		}},
		{"untrusted native peer", func(c *ProjectionAuthorityHandlerConfig) {
			c.NativeWorkloads.CallerURI = "spiffe://test.example/untrusted"
		}},
		{"untrusted proof peer", func(c *ProjectionAuthorityHandlerConfig) {
			c.NativeWorkloads.ProofCallerURI = "spiffe://test.example/untrusted"
		}},
		{"shared proof and reconcile credentials", func(c *ProjectionAuthorityHandlerConfig) {
			c.NativeWorkloads.ProofCallerURI = c.NativeWorkloads.CallerURI
		}},
		{"same proof and human reconciler peer", func(c *ProjectionAuthorityHandlerConfig) {
			c.NativeWorkloads.ProofCallerURI = workloadTargetOtherPeer
			c.ReconcilerURIs, c.ProjectEnrollments = []string{workloadTargetOtherPeer}, []ProjectProjectionEnrollment{}
		}},
		{"same static workload peer", func(c *ProjectionAuthorityHandlerConfig) {
			c.WorkloadEnrollments = []RuntimeBindingEnrollment{{Identity: input.identity(), CallerURIs: []string{workloadTargetTestPeer}}}
		}},
		{"same human reconciler peer", func(c *ProjectionAuthorityHandlerConfig) {
			c.ReconcilerURIs, c.ProjectEnrollments = []string{workloadTargetTestPeer}, []ProjectProjectionEnrollment{}
		}},
		{"missing native reader", func(c *ProjectionAuthorityHandlerConfig) { c.NativeWorkloads.Read = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeWorkloadRouteConfig(input)
			tc.edit(&cfg)
			if handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg); handler != nil || err == nil {
				t.Fatal("native workload routes started with invalid peer or backend")
			}
		})
	}
}

func TestNativeWorkloadRoutesReadCurrentAssignmentBeforeIAM(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		editRequest                  func(*RuntimeBindingRequest)
		editTarget                   func(*ioriv1.ControllerTarget)
		selectionAbsent, readFailure bool
		allowed                      bool
		bindingErr, targetErr        error
	}{
		{name: "exact active target", allowed: true},
		{name: "stale binding revision", editRequest: func(q *RuntimeBindingRequest) { q.Scope.Revision = "1" }, bindingErr: vaultkv.ErrUnavailable},
		{name: "stale binding generation", editRequest: func(q *RuntimeBindingRequest) { q.Scope.AssignmentGeneration = "1" }, bindingErr: vaultkv.ErrUnavailable},
		{name: "different namespace UID", editRequest: func(q *RuntimeBindingRequest) { q.Scope.NamespaceUID = "190208ba-3877-448b-a182-258cbe522260" },
			targetErr: ErrWorkloadTargetWithdrawn},
		{name: "withdrawn enrollment", selectionAbsent: true, targetErr: ErrWorkloadTargetWithdrawn},
		{name: "uncertain physical read", readFailure: true, bindingErr: vaultkv.ErrUnavailable, targetErr: vaultkv.ErrUnavailable},
		{name: "outdated plan", editTarget: func(p *ioriv1.ControllerTarget) { p.PlanState, p.Current = "outdated", nil }},
		{name: "foreign workload target in reply", editTarget: func(p *ioriv1.ControllerTarget) {
			target := store.FenceTarget{Kind: "workloads", TargetID: "other-target"}
			p.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: target.Kind, TargetId: target.TargetID}}
			_, p.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{target})
		}, bindingErr: vaultkv.ErrUnavailable, targetErr: vaultkv.ErrUnavailable},
		{name: "foreign address in reply", editTarget: func(p *ioriv1.ControllerTarget) { p.Target.Address.AccountId = "acc123456789abcdefgh" },
			bindingErr: vaultkv.ErrUnavailable, targetErr: vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, input, profile := nativeWorkloadRouteFixture(t)
			request := workloadTargetRequestFor(input)
			target := workloadTargetFixture(t, request)
			input.Scope.AssignmentGeneration = strconv.FormatInt(target.GetTarget().GetGeneration(), 10)
			input.Scope.Revision = strconv.FormatInt(target.GetTarget().GetRevision(), 10)
			cfg := nativeWorkloadRouteConfig(input)
			var reads atomic.Int32
			if tc.selectionAbsent {
				cfg.NativeWorkloadEnrollments = workloadEnrollmentReaderFunc(func(context.Context, store.Address, string) (*store.WorkloadEnrollment, error) {
					return nil, nil
				})
			}
			if tc.editTarget != nil {
				tc.editTarget(target)
			}
			cfg.NativeWorkloads.Read = func(_ context.Context, identity RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) {
				reads.Add(1)
				if tc.readFailure {
					return nil, vaultkv.ErrUnavailable
				}
				if identity != request.Identity {
					return nil, nil
				}
				return target, nil
			}
			if tc.editRequest != nil {
				tc.editRequest(&input)
			}
			handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
			if err != nil {
				t.Fatal(err)
			}
			transport := roleOwnerTestTLSClient(t, workloadTargetTestPeer, handler.ServeHTTP)
			targetClient, err := NewWorkloadTargetClient(transport, input.InstallationID, input.VaultProfileDigest, input.identity(), request.TargetID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := targetClient.GetTarget(t.Context(), input.Scope.EnvironmentID)
			if (got != nil) != (tc.targetErr == nil) || !errors.Is(err, tc.targetErr) {
				t.Fatalf("target = %t, %v, want %v", got != nil, err, tc.targetErr)
			}
			if tc.allowed {
				live := got.GetLiveWorkloadIdentity()
				if live.GetServiceAccountId() != nativeWorkloadTestSVA || live.GetClientId() != nativeWorkloadTestClientID ||
					live.GetClusterId() != input.Scope.ClusterID || live.GetAudience() != nativeWorkloadTestAudience ||
					!time.Now().Before(live.GetExpiresAt().AsTime()) || target.GetLiveWorkloadIdentity() != nil {
					t.Fatalf("native projection did not provide a fresh, request-scoped enrollment: %+v", live)
				}
				foreign, err := NewWorkloadTargetClient(transport, input.InstallationID, input.VaultProfileDigest, input.identity(), "other-target")
				if err != nil {
					t.Fatal(err)
				}
				if got, err := foreign.GetTarget(t.Context(), input.Scope.EnvironmentID); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
					t.Fatalf("foreign target returned a declaration: %v", err)
				}
			}
			bindings, err := NewRuntimeBindingClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := bindings.AuthorizeRuntimeBindings(t.Context(), input); got != tc.allowed || !errors.Is(err, tc.bindingErr) {
				t.Fatalf("bindings = %t, %v, want %t, %v", got, err, tc.allowed, tc.bindingErr)
			}
			wantReads := int32(2)
			if tc.selectionAbsent {
				wantReads = 0
			}
			if reads.Load() != wantReads {
				t.Fatalf("physical assignment verification made %d reads, want %d", reads.Load(), wantReads)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if (!tc.allowed && (len(f.checks) != 0 || len(f.reads) != 0)) || (tc.allowed && len(f.checks) != 2) {
				t.Fatalf("incorrect fresh IAM checks: %+v", f.checks)
			}
		})
	}
}

func nativeWorkloadRouteFixture(t *testing.T) (*runtimeBindingFixture, RuntimeBindingRequest, Profile) {
	t.Helper()
	f, input, profile := runtimeBindingFixtureFor(t)
	input.SubjectID, input.ClientID = "service_account:"+nativeWorkloadTestSVA, nativeWorkloadTestClientID
	f.subject = input.SubjectID
	return f, input, profile
}

func nativeWorkloadRouteConfig(input RuntimeBindingRequest) ProjectionAuthorityHandlerConfig {
	address := workloadTargetRequestFor(input).address()
	address.EnvironmentID = ""
	now := time.Now().UTC().Truncate(time.Microsecond)
	return ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{workloadTargetTestPeer, workloadTargetOtherPeer}, Timeout: maxWindow,
		Projects: []RoleProject{{AccountID: address.AccountID, ProjectID: address.ProjectID}}, WorkloadVaultNamespace: input.Scope.VaultNamespace,
		NativeWorkloadAudience: nativeWorkloadTestAudience,
		NativeWorkloadEnrollments: workloadEnrollmentReaderFunc(func(_ context.Context, key store.Address, cluster string) (*store.WorkloadEnrollment, error) {
			if key != address || cluster != input.Scope.ClusterID {
				return nil, store.ErrWorkloadEnrollmentInvalid
			}
			return &store.WorkloadEnrollment{Address: key, ClusterID: cluster, ServiceAccountID: nativeWorkloadTestSVA,
				ClientID: nativeWorkloadTestClientID, Audience: nativeWorkloadTestAudience, ExpiresAt: now.Add(time.Hour), NativeSourceVersion: now}, nil
		}),
		NativeWorkloads: &NativeWorkloadRoutes{
			CallerURI: workloadTargetTestPeer, TargetID: workloadTargetTestID,
			List: func(context.Context, string) (NativeWorkloadPage, error) { return NativeWorkloadPage{}, nil },
			Read: func(context.Context, RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) { return nil, nil },
		},
	}
}

func TestNativeRuntimePeerReadsOnlyItsWorkloadTarget(t *testing.T) {
	f, input, profile := nativeWorkloadRouteFixture(t)
	request := workloadTargetRequestFor(input)
	target := workloadTargetFixture(t, request)
	const peer = "spiffe://test.example/iori-proxy/workload-target-reader"
	cfg := nativeWorkloadRouteConfig(input)
	cfg.NativeWorkloads.RuntimeCallerURI = peer
	cfg.NativeWorkloads.Read = func(_ context.Context, identity RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) {
		if identity != request.Identity {
			t.Fatal("runtime peer reached a different workload")
		}
		return target, nil
	}
	handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLSClient(t, peer, handler.ServeHTTP)
	client, err := NewWorkloadTargetClient(transport, input.InstallationID, input.VaultProfileDigest, input.identity(), request.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	current, err := client.GetTarget(t.Context(), input.Scope.EnvironmentID)
	if err != nil || current.GetLiveWorkloadIdentity().GetClientId() != input.ClientID {
		t.Fatalf("target lookup returned no current enrollment: %v", err)
	}
	for _, path := range []string{ProjectionAuthorityPath, NativeWorkloadCatalogPath, NativeWorkloadHistoryPath, RuntimeBindingPath, ProjectProjectionPath} {
		other, err := newProjectionAuthorityTransport(transport, path, maxRoleOwnerResponse)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := other.PostStatus(t.Context(), []byte(`{}`)); err != nil || status != http.StatusForbidden {
			t.Fatalf("runtime peer reached %q: %d %v", path, status, err)
		}
	}
	cfg.CallerURIs = append(cfg.CallerURIs, peer)
	if _, err := NewProjectionAuthorityHandler(f.authority(t, profile), cfg); err == nil {
		t.Fatal("runtime-only peer accepted in the generic caller list")
	}
}
