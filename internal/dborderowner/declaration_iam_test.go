// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseDeclarationIAMMatchesEveryEnrolledCoordinate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*service.BindingQuery)
		want   bool
	}{
		{name: "exact ValidateSpec", want: true},
		{name: "exact ReplaceSpec", change: func(q *service.BindingQuery) { q.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName }, want: true},
		{name: "different component", change: func(q *service.BindingQuery) { q.ComponentID = "worker" }},
		{name: "different variable", change: func(q *service.BindingQuery) { q.EnvName = "DATABASE_OTHER_URL" }},
		{name: "different source", change: func(q *service.BindingQuery) { q.SourceID = "db-other" }},
		{name: "different version", change: func(q *service.BindingQuery) { q.Version = "other-version" }},
		{name: "different key", change: func(q *service.BindingQuery) { q.Key = "other-key" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, request := databaseDeclarationIAMFixture()
			if tc.change != nil {
				tc.change(&request.Queries[0])
			}
			checks := 0
			cfg.CheckSubject = func(ctx context.Context, subject, object, relation string) (bool, error) {
				checks++
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(request.Actor.ExpiresAt) || subject != request.Actor.SubjectID ||
					object != "iori_environment:"+cfg.Scope.Address.EnvironmentID || relation != "v_writespec" {
					t.Fatal("IAM check lost the exact original subject, Environment, or deadline")
				}
				return true, nil
			}
			owner, err := NewDatabaseDeclarationIAM(cfg)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Enrollments[0].Version = "mutated-after-startup"
			got, err := owner.CheckDatabaseDeclarations(t.Context(), request)
			if err != nil || len(got) != 1 || got[0].Query != request.Queries[0] || got[0].Available != tc.want || checks != 1 {
				t.Fatalf("wrong permission or query echo: %v, err=%v, checks=%d", got, err, checks)
			}
		})
	}
}

func TestDatabaseDeclarationIAMDenialAndUnavailableBatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*referencemeta.DatabaseDeclarationCheck)
		checkErr   error
		allow      bool
		cancel     bool
		want       []bool
		wantErr    error
		wantChecks int
	}{
		{name: "valid accountless user", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Actor.AccountID = "" }, allow: true, want: []bool{true, false}, wantChecks: 1},
		{name: "explicit IAM denial", want: []bool{false, false}, wantChecks: 1},
		{name: "different asserted account", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Actor.AccountID = "account-2" }, want: []bool{false, false}},
		{name: "expired actor", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Actor.ExpiresAt = time.Unix(10, 0) }, wantErr: access.ErrUnauthenticated},
		{name: "independent actor rejection", checkErr: access.ErrUnauthenticated, wantErr: access.ErrUnauthenticated, wantChecks: 1},
		{name: "IAM failure", checkErr: errors.New("unauthenticated adapter transport"), wantErr: ErrUnavailable, wantChecks: 1},
		{name: "cancellation during IAM check", allow: true, cancel: true, wantErr: ErrUnavailable, wantChecks: 1},
		{name: "untrusted peer pin", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Peer.SPKISHA256[0] ^= 1 }, wantErr: ErrUnavailable},
		{name: "untrusted peer URI", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Peer.URI = "spiffe://iori.example/other" }, wantErr: ErrUnavailable},
		{name: "untrusted peer role", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Peer.Role = referencemeta.DatabaseProvisionerRole }, wantErr: ErrUnavailable},
		{name: "wrong installation", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.InstallationID = "other-installation" }, wantErr: ErrUnavailable},
		{name: "missing service account scope", change: func(r *referencemeta.DatabaseDeclarationCheck) {
			r.Actor.SubjectID, r.Actor.AccountID, r.Actor.ACRLevel = "service_account:app", "", 0
		}, wantErr: ErrUnavailable},
		{name: "second selector differs in Project", change: func(r *referencemeta.DatabaseDeclarationCheck) { r.Queries[1].Address.ProjectID = "other-project" }, wantErr: ErrUnavailable},
		{name: "second selector differs in RPC", change: func(r *referencemeta.DatabaseDeclarationCheck) {
			r.Queries[1].RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
		}, wantErr: ErrUnavailable},
		{name: "duplicate variable for one component", change: func(r *referencemeta.DatabaseDeclarationCheck) {
			r.Queries[1].EnvName = r.Queries[0].EnvName
		}, wantErr: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, request := databaseDeclarationIAMFixture()
			alternate := request.Queries[0]
			alternate.EnvName = "DATABASE_CA"
			alternate.Key = "ca"
			request.Queries = append(request.Queries, alternate)
			if tc.change != nil {
				tc.change(&request)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			checks := 0
			cfg.CheckSubject = func(context.Context, string, string, string) (bool, error) {
				checks++
				if tc.cancel {
					cancel()
				}
				return tc.allow, tc.checkErr
			}
			owner, err := NewDatabaseDeclarationIAM(cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := owner.CheckDatabaseDeclarations(ctx, request)
			if !errors.Is(err, tc.wantErr) || checks != tc.wantChecks || len(got) != len(tc.want) {
				t.Fatalf("wrong batch outcome: %v, err=%v, checks=%d", got, err, checks)
			}
			for i, want := range tc.want {
				if got[i].Query != request.Queries[i] || got[i].Available != want {
					t.Errorf("wrong result for item %d: %v", i, got[i])
				}
			}
		})
	}
}

func TestDatabaseDeclarationIAMRequiresTrustedEnrollmentAtStartup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*DatabaseDeclarationIAMConfig)
	}{
		{name: "missing IAM authority", change: func(c *DatabaseDeclarationIAMConfig) { c.CheckSubject = nil }},
		{name: "empty selector enrollment", change: func(c *DatabaseDeclarationIAMConfig) { c.Enrollments = nil }},
		{name: "invalid Environment", change: func(c *DatabaseDeclarationIAMConfig) { c.Scope.Address.EnvironmentID = "arbitrary" }},
		{name: "selector wildcard", change: func(c *DatabaseDeclarationIAMConfig) { c.Enrollments[0].Version = "*" }},
		{name: "duplicate selector", change: func(c *DatabaseDeclarationIAMConfig) { c.Enrollments = append(c.Enrollments, c.Enrollments[0]) }},
		{name: "missing peer pin", change: func(c *DatabaseDeclarationIAMConfig) { c.Peers[0].SPKISHA256 = [sha256.Size]byte{} }},
		{name: "workload-role peer", change: func(c *DatabaseDeclarationIAMConfig) { c.Peers[0].Role = referencemeta.DatabaseVerifierRole }},
		{name: "duplicate peer pin", change: func(c *DatabaseDeclarationIAMConfig) {
			other := c.Peers[0]
			other.URI = "spiffe://iori.example/other"
			c.Peers = append(c.Peers, other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := databaseDeclarationIAMFixture()
			tc.change(&cfg)
			owner, err := NewDatabaseDeclarationIAM(cfg)
			if owner != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid configuration accepted: %v", err)
			}
		})
	}
}

func TestDatabaseDeclarationIAMPreservesRegistryAndLiveMetadataChecks(t *testing.T) {
	metadata, publication := metadataFixture()
	cfg, request := databaseDeclarationIAMFixture()
	metadata.scope, publication.Key.Scope = cfg.Scope, cfg.Scope
	ca := request.Queries[0]
	ca.Key, ca.EnvName = "ca", "DATABASE_CA"
	request.Queries = append(request.Queries, ca)
	cfg.Enrollments = append(cfg.Enrollments, databaseDeclarationEnrollment(ca))
	var checks, reads, observations int
	allowed := true
	cfg.CheckSubject = func(context.Context, string, string, string) (bool, error) {
		checks++
		return allowed, nil
	}
	owner, err := NewDatabaseDeclarationIAM(cfg)
	if err != nil {
		t.Fatal(err)
	}
	metadata.declaration = owner
	metadata.find = func(_ context.Context, scope Scope, source, version string) (Publication, error) {
		reads++
		if checks != 1 || scope != cfg.Scope || source != publication.Binding.SourceID || version != publication.Binding.LogicalVersion {
			t.Fatal("registry lookup escaped exact IAM permission and publication coordinates")
		}
		return publication, nil
	}
	metadata.observe = func(_ context.Context, actual Publication) (DatabaseBindingObservation, error) {
		observations++
		if actual != publication {
			t.Fatal("the observer did not receive the trusted registry publication")
		}
		fact := liveMetadata(actual)
		fact.Fields = []string{"dsn"}
		return fact, nil
	}
	got, err := metadata.CheckDatabaseDeclarations(t.Context(), request)
	if err != nil || len(got) != 2 || !got[0].Available || got[1].Available || checks != 1 || reads != 1 || observations != 1 {
		t.Fatalf("positive IAM bypassed the registry or live field check: %v, %v", got, err)
	}
	allowed = false
	got, err = metadata.CheckDatabaseDeclarations(t.Context(), request)
	if err != nil || len(got) != 2 || slices.ContainsFunc(got, func(result service.BindingResult) bool { return result.Available }) ||
		checks != 2 || reads != 1 || observations != 1 {
		t.Fatalf("a new denied attempt consulted the registry or the observer: %v, %v", got, err)
	}
}

func databaseDeclarationIAMFixture() (DatabaseDeclarationIAMConfig, referencemeta.DatabaseDeclarationCheck) {
	scope := Scope{InstallationID: "installation-1", Address: store.Address{
		AccountID: "account-1", ProjectID: "project-1", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
	}}
	peer := referencemeta.DatabaseOwnerPeer{URI: "spiffe://iori.example/api", Role: referencemeta.DatabaseDeclarationRole,
		SPKISHA256: sha256.Sum256([]byte("enrolled-fixture-key"))}
	query := service.BindingQuery{Address: scope.Address, RPC: ioriv1.EnvironmentService_ValidateSpec_FullMethodName,
		ComponentID: "web", Kind: "database", EnvName: "DATABASE_URL", SourceID: "db-source", Version: "initial", Key: "dsn"}
	return DatabaseDeclarationIAMConfig{Scope: scope, Peers: []referencemeta.DatabaseOwnerPeer{peer},
			Enrollments:  []DatabaseDeclarationEnrollment{databaseDeclarationEnrollment(query)},
			CheckSubject: func(context.Context, string, string, string) (bool, error) { return true, nil },
		}, referencemeta.DatabaseDeclarationCheck{InstallationID: scope.InstallationID, Peer: peer,
			Actor: referencemeta.DatabaseDeclarationActor{SubjectID: "user:original", ClientID: "client-1", AccountID: scope.Address.AccountID,
				ACRLevel: 2, ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Minute)},
			Queries: []service.BindingQuery{query},
		}
}
