// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestScopedWorkloadGuardPassesExactVerifiedRequestAndUsesOneVerdict(t *testing.T) {
	cfg, req := scopedGuardFixture()
	proofDigest := req.Approval.Query.MaterialDigest
	backendErr := errors.New("unavailable owner")
	for _, test := range []struct {
		name    string
		verdict ScopedGuardVerdict
		err     error
		cancel  bool
		allowed bool
		wantErr error
	}{
		{name: "confirmed", verdict: ScopedGuardConfirmed, allowed: true},
		{name: "denied", verdict: ScopedGuardDenied},
		{name: "zero verdict", wantErr: ErrApprovalUnavailable},
		{name: "unknown verdict", verdict: 255, wantErr: ErrApprovalUnavailable},
		{name: "error overrides positive", verdict: ScopedGuardConfirmed, err: backendErr, wantErr: ErrApprovalUnavailable},
		{name: "error overrides denial", verdict: ScopedGuardDenied, err: backendErr, wantErr: ErrApprovalUnavailable},
		{name: "expired context overrides positive", verdict: ScopedGuardConfirmed, cancel: true, wantErr: ErrApprovalUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			observer, err := NewScopedWorkloadRouteObserver(req.Endpoint, cfg,
				func(ctx context.Context, got workloadgrant.Request, proof string) (ScopedGuardVerdict, error) {
					calls++
					deadline, exists := ctx.Deadline()
					if !reflect.DeepEqual(req, got) || proof != proofDigest || !exists || !deadline.Equal(req.Deadline) {
						t.Fatal("scoped observer did not receive the verified proof metadata and original deadline")
					}
					got.Keys[0] = "observer-local"
					if test.cancel {
						cancel()
					}
					return test.verdict, test.err
				})
			if err != nil {
				t.Fatal(err)
			}
			allowed, err := observer.ConfirmWorkloadRead(ctx, req, proofDigest)
			if allowed != test.allowed || !errors.Is(err, test.wantErr) || calls != 1 || req.Keys[0] != "url" {
				t.Fatalf("unexpected scoped result, calls or key mutation: allowed=%t, calls=%d, err=%v", allowed, calls, err)
			}
		})
	}
}

func TestScopedWorkloadGuardRejectsWrongInstalledScopeBeforeObserver(t *testing.T) {
	cfg, req := scopedGuardFixture()
	proofDigest := req.Approval.Query.MaterialDigest
	observe := func(context.Context, workloadgrant.Request, string) (ScopedGuardVerdict, error) {
		t.Error("scoped observer reached for an uninstalled or expired request")
		return ScopedGuardConfirmed, nil
	}
	if _, err := NewScopedWorkloadRouteObserver(req.Endpoint, cfg, nil); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatal("installed route did not reject a missing driver")
	}
	badEndpoint := req.Endpoint
	badEndpoint.Namespace = "elsewhere"
	if _, err := NewScopedWorkloadRouteObserver(badEndpoint, cfg, observe); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatal("installed route accepted a separate Vault trust boundary")
	}
	observer, err := NewScopedWorkloadRouteObserver(req.Endpoint, cfg, observe)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*workloadgrant.Request)
		want error
	}{
		{"observation endpoint is not the guard endpoint", func(r *workloadgrant.Request) { r.Endpoint = cfg.Observation.Vault }, nil},
		{"reference on another mount", func(r *workloadgrant.Request) { r.Reference.Path = "apps/data/tenant/ready" }, nil},
		{"different installation", func(r *workloadgrant.Request) { r.Approval.Scope.InstallationID = "foreign" }, nil},
		{"different cluster", func(r *workloadgrant.Request) { r.Approval.Scope.ClusterID = "foreign" }, nil},
		{"different tenant", func(r *workloadgrant.Request) { r.Approval.Scope.AccountID = "foreign" }, nil},
		{"different project within the same tenant", func(r *workloadgrant.Request) { r.Approval.Scope.ProjectID = "foreign" }, nil},
		{"different application", func(r *workloadgrant.Request) { r.Approval.Scope.ApplicationID = "iap-0123456789abcdefh" }, nil},
		{"different environment", func(r *workloadgrant.Request) { r.Approval.Scope.EnvironmentID = "ien-0123456789abcdefh" }, nil},
		{"different component", func(r *workloadgrant.Request) { r.Approval.Scope.ComponentID = "other" }, nil},
		{"different workload target", func(r *workloadgrant.Request) { r.Approval.FenceTargetID = "other" }, nil},
		{"job proof", func(r *workloadgrant.Request) { r.Approval.Job.RunKey = "old-run" }, nil},
		{"uninstalled issuer", func(r *workloadgrant.Request) { r.Token.Issuer = "https://elsewhere.test" }, nil},
		{"malformed attempt", func(r *workloadgrant.Request) { r.AttemptID = "" }, ErrApprovalUnavailable},
		{"expired proof", func(r *workloadgrant.Request) { r.Deadline = req.StartedAt }, ErrApprovalUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := req
			test.edit(&input)
			if ok, err := observer.ConfirmWorkloadRead(t.Context(), input, proofDigest); ok || !errors.Is(err, test.want) {
				t.Fatalf("unexpected scoped result: allowed=%t, err=%v", ok, err)
			}
		})
	}
	if ok, err := observer.ConfirmWorkloadRead(t.Context(), req, "invalid"); ok || !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("accepted malformed proof digest: allowed=%t, err=%v", ok, err)
	}
}

func TestScopedWorkloadGuardChecksObservedUIDAfterLiveVerdict(t *testing.T) {
	cfg, req := scopedGuardFixture()
	for _, stale := range []struct {
		name string
		edit func(*workloadgrant.Request)
	}{
		{"namespace recreated", func(r *workloadgrant.Request) { r.Approval.Scope.NamespaceUID = brokerUID("9") }},
		{"service account recreated", func(r *workloadgrant.Request) { r.Approval.Scope.ServiceAccountUID = brokerUID("9") }},
		{"deployment recreated", func(r *workloadgrant.Request) { r.Approval.RootControllerUID = brokerUID("9") }},
	} {
		t.Run(stale.name, func(t *testing.T) {
			for _, liveErr := range []error{nil, ErrApprovalUnavailable} {
				calls := 0
				observer, err := NewScopedWorkloadRouteObserver(req.Endpoint, cfg,
					func(context.Context, workloadgrant.Request, string) (ScopedGuardVerdict, error) {
						calls++
						return ScopedGuardConfirmed, liveErr
					})
				if err != nil {
					t.Fatal(err)
				}
				input := req
				stale.edit(&input)
				if ok, err := observer.ConfirmWorkloadRead(t.Context(), input, req.Approval.Query.MaterialDigest); ok ||
					calls != 1 || !errors.Is(err, liveErr) {
					t.Fatalf("stale UID bypassed current observation: allowed=%t calls=%d err=%v, want %v", ok, calls, err, liveErr)
				}
			}
		})
	}
}

func scopedGuardFixture() (ScopedGuardRouteConfig, workloadgrant.Request) {
	const issuer = "https://kaname.test"
	approval := brokerApproval()
	scope := approval.Scope
	canonical := vaultkv.Endpoint{Origin: "https://vault.test", Namespace: scope.VaultNamespace,
		KVMount: "apps", AuthMode: vaultkv.AuthProtectedOAuth}
	guard := canonical
	guard.KVMount = "provider/db"
	cfg := ScopedGuardRouteConfig{
		Observation: ObservationInstallation{InstallationID: scope.InstallationID, ClusterID: scope.ClusterID, FederationAudience: issuer, Vault: canonical},
		Address:     store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID},
		TargetID:    approval.FenceTargetID, ComponentID: scope.ComponentID, NamespaceUID: scope.NamespaceUID,
		ServiceAccountUID: scope.ServiceAccountUID, DeploymentUID: approval.RootControllerUID,
	}
	now := time.Now()
	req := workloadgrant.Request{
		AttemptID: brokerUID("6"), StartedAt: now.Add(-time.Second), Deadline: now.Add(time.Minute),
		Approval: approval, Endpoint: guard, Reference: workloaddelivery.Reference{Path: "provider/db/data/tenant/ready", Version: "17"},
		Keys: []string{"url"}, Token: vaultgrant.ProtectedToken{
			Issuer: issuer, Audience: approval.VaultAudience, Digest: sha256.Sum256([]byte("verified workload bearer")),
			Actor: access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID, ClientID: approval.ClientID,
				AccountID: scope.AccountID, ExpiresAt: now.Add(time.Hour)},
		},
	}
	return cfg, req
}
