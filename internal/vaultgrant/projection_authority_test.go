// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const projectionFixtureNonce = "AAAAAAAAAAAAAAAAAAAAAA"

func TestProjectionAuthorityReadsExactVaultScope(t *testing.T) {
	for _, tc := range []struct {
		name        string
		kind        vaultkv.Kind
		rpc         string
		purpose     vaultkv.Purpose
		operation   vaultkv.Operation
		version     int64
		predecessor int64
		grantRead   int64
		wantVerbs   []string
	}{
		{"config-head", vaultkv.KindConfig, ioriv1.ConfigService_Get_FullMethodName,
			vaultkv.PurposeRead, vaultkv.OperationDataRead, 2, 0, 0, []string{"v_readconfig", "v_readconfigvalues"}},
		{"secret-version", vaultkv.KindSecret, ioriv1.SecretService_ReadValue_FullMethodName,
			vaultkv.PurposeRead, vaultkv.OperationDataRead, 2, 0, 2, []string{"v_readsecretvalue"}},
		{"config-reference", vaultkv.KindConfig, ioriv1.EnvironmentService_ValidateSpec_FullMethodName,
			vaultkv.PurposeReference, vaultkv.OperationSubkeysRead, 2, 0, 2, []string{"v_writespec", "v_useconfig"}},
		{"secret-reference", vaultkv.KindSecret, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName,
			vaultkv.PurposeReference, vaultkv.OperationSubkeysRead, 2, 0, 2, []string{"v_writespec", "v_usesecret"}},
		{"create", vaultkv.KindSecret, ioriv1.SecretService_Create_FullMethodName,
			vaultkv.PurposeWrite, vaultkv.OperationCASCreate, 1, 0, 0, []string{"v_createsecret"}},
		{"update", vaultkv.KindConfig, ioriv1.ConfigService_Update_FullMethodName,
			vaultkv.PurposeWrite, vaultkv.OperationCASCreate, 4, 2, 0, []string{"v_updateconfig"}},
		{"recover-delete", vaultkv.KindSecret, ioriv1.SecretService_Delete_FullMethodName,
			vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead, 2, 2, 0, []string{"v_deletesecret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, profile, request := newProjectionAuthorityFixture(t)
			request.Access.RPC, request.Target.Kind = tc.rpc, tc.kind
			request.Target.Version, request.Access.ExpectedVersion = tc.version, tc.predecessor
			request.Purpose, request.Operation = tc.purpose, tc.operation
			if tc.kind == vaultkv.KindSecret {
				request.Target.ResourceID = "ise-0123456789abcdefg"
			}
			if isScopeMutation(tc.purpose) {
				request.Access.IntentID = scopeTestOp
				marker, err := vaultkv.MarkerName(projectionFixtureNonce)
				if err != nil {
					t.Fatal(err)
				}
				request.MarkerDigest = taggedSHA256([]byte(marker))
				if scopeMutations[tc.rpc].Action == "delete" {
					request.Target.RetireOperationID = scopeTestOp
				}
			}
			input, want := f.setup(t, profile, request)
			candidate, err := f.authority(t, profile).ReadCandidate(t.Context(), input)
			if err != nil || candidate == nil || *candidate != want {
				t.Fatalf("authoritative candidate = %+v, %v, want %+v", candidate, err, want)
			}
			var gotVerbs []string
			for _, decision := range f.checks {
				gotVerbs = append(gotVerbs, decision.Relation)
			}
			if !slices.Equal(gotVerbs, tc.wantVerbs) {
				t.Fatalf("IAM checks = %+v, want %v", f.checks, tc.wantVerbs)
			}
			if isScopeMutation(tc.purpose) {
				if len(f.itemVersions) != 0 || f.intentReads != 2 {
					t.Fatalf("mutation read a different source: items %v, intents %d", f.itemVersions, f.intentReads)
				}
			} else if !slices.Equal(f.itemVersions, []int64{tc.grantRead, tc.grantRead}) || f.intentReads != 0 {
				t.Fatalf("read used different versions: items %v, intents %d", f.itemVersions, f.intentReads)
			}
		})
	}
}

func TestProjectionAuthorityFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*projectionAuthorityFixture, *ProjectionCandidateRequest)
		err  error
	}{
		{"other tenant", func(_ *projectionAuthorityFixture, q *ProjectionCandidateRequest) {
			q.Scope.AccountID = "foreign-account"
		}, nil},
		{"unknown client", func(_ *projectionAuthorityFixture, q *ProjectionCandidateRequest) { q.Scope.ClientID = "unapproved" }, nil},
		{"malformed version", func(_ *projectionAuthorityFixture, q *ProjectionCandidateRequest) { q.Scope.ResourceVersion = "02" }, vaultkv.ErrInvalid},
		{"foreign profile", func(_ *projectionAuthorityFixture, q *ProjectionCandidateRequest) {
			q.ProfileDigest = issuerTestDigest("foreign")
		}, vaultkv.ErrInvalid},
		{"tombstone", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) { f.item.DeletedAt = new(time.Now()) }, nil},
		{"stale head", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) { f.item.Version++ }, nil},
		{"IAM denial", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.denyRelation = "v_readconfigvalues"
		}, nil},
		{"IAM unavailable", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.iamError = errors.New("private backend error")
		}, vaultkv.ErrUnavailable},
		{"WAL unavailable", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.readError = store.ErrWALUnavailable
		}, vaultkv.ErrUnavailable},
		{"unregistered", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) { f.unregistered = true }, nil},
		{"wrong model", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) { f.wrongModel = true }, vaultkv.ErrUnavailable},
		{"head changed during IAM check", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.duringCheck = func() { f.item.Version++ }
		}, nil},
		{"WAL closes after IAM check", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.duringCheck = func() { f.readError = store.ErrWALUnavailable }
		}, vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, profile, request := newProjectionAuthorityFixture(t)
			input, _ := f.setup(t, profile, request)
			tc.edit(f, &input)
			candidate, err := f.authority(t, profile).ReadCandidate(t.Context(), input)
			if candidate != nil || !errors.Is(err, tc.err) {
				t.Fatalf("invalid candidate = %+v, %v, want error %v", candidate, err, tc.err)
			}
		})
	}
}

func TestProjectionAuthorityAcceptsOnlyBoundPendingIntent(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*projectionAuthorityFixture, *ProjectionCandidateRequest)
	}{
		{"closed", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.intent.State = store.VaultIntentClosed
		}},
		{"committed", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.intent.State = store.VaultIntentCommitted
		}},
		{"different owner", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.intent.Pending.Actor.SubjectID = "user:other"
		}},
		{"different client", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.intent.Pending.Actor.ClientID = "other-primary"
		}},
		{"different account", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.intent.Pending.OwnerAccountID = "foreign"
		}},
		{"different version", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) { f.intent.Pending.Version++ }},
		{"stale predecessor", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.readError = store.ErrVaultVersionConflict
		}},
		{"closed during authorization", func(f *projectionAuthorityFixture, _ *ProjectionCandidateRequest) {
			f.duringCheck = func() { f.intent.State = store.VaultIntentClosed }
		}},
		{"known alternate Vault client", func(_ *projectionAuthorityFixture, q *ProjectionCandidateRequest) { q.Scope.ClientID = "other-vault" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, profile, request := newProjectionAuthorityFixture(t)
			request.Access.RPC = ioriv1.ConfigService_Update_FullMethodName
			request.Purpose, request.Operation = vaultkv.PurposeRecover, vaultkv.OperationSubkeysRead
			request.Access.IntentID, request.Access.ExpectedVersion = scopeTestOp, 1
			marker, err := vaultkv.MarkerName(projectionFixtureNonce)
			if err != nil {
				t.Fatal(err)
			}
			request.MarkerDigest = taggedSHA256([]byte(marker))
			input, _ := f.setup(t, profile, request)
			tc.edit(f, &input)
			candidate, err := f.authority(t, profile).ReadCandidate(t.Context(), input)
			if candidate != nil || err != nil {
				t.Fatalf("non-current or unbound candidate = %+v, %v", candidate, err)
			}
		})
	}
}

func TestProjectionAuthorityPrivateReader(t *testing.T) {
	f, profile, request := newProjectionAuthorityFixture(t)
	input, want := f.setup(t, profile, request)
	allowed := RoleProject{AccountID: input.Scope.AccountID, ProjectID: input.Scope.ProjectID}
	newServer := func(peer string) *ProjectionAuthorityClient {
		t.Helper()
		handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), ProjectionAuthorityHandlerConfig{
			CallerURIs: []string{peer, "spiffe://test.example/projector/reconcile"}, Projects: []RoleProject{allowed}, Timeout: maxWindow,
		})
		if err != nil {
			t.Fatal(err)
		}
		transport := roleOwnerTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" || r.URL.Path != ProjectionAuthorityPath {
				t.Error("candidate discovery sent an unexpected path or credential")
			}
			handler.ServeHTTP(w, r)
		})
		client, err := NewProjectionAuthorityClient(transport)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := newServer("spiffe://test.example/iori/role-reader")
	got, err := client.ReadCandidate(t.Context(), input)
	if err != nil || got == nil || *got != want {
		t.Fatalf("private candidate = %+v, %v, want %+v", got, err, want)
	}
	foreign := newServer("spiffe://test.example/iori/other-peer")
	if got, err := foreign.ReadCandidate(t.Context(), input); got != nil || err != vaultkv.ErrUnavailable {
		t.Fatalf("foreign mTLS client read a candidate: %+v, %v", got, err)
	}
	input.Scope.ProjectID = "prj-outside-allowlist"
	if got, err := client.ReadCandidate(t.Context(), input); got != nil || err != vaultkv.ErrUnavailable {
		t.Fatalf("unapproved project read a candidate: %+v, %v", got, err)
	}
	input.Scope.ProjectID = allowed.ProjectID
	input.Scope.ResourceVersion = "3"
	if got, err := client.ReadCandidate(t.Context(), input); got != nil || err != nil {
		t.Fatalf("explicit negative result = %+v, %v", got, err)
	}
}

type projectionAuthorityFixture struct {
	t            *testing.T
	mu           sync.Mutex
	request      ProjectionCandidateRequest
	item         *store.VaultItem
	intent       store.VaultGrantIntent
	itemVersions []int64
	intentReads  int
	checks       []Authorization
	readError    error
	iamError     error
	denyRelation string
	unregistered bool
	wrongModel   bool
	duringCheck  func()
}

func newProjectionAuthorityFixture(t *testing.T) (*projectionAuthorityFixture, Profile, vaultkv.GrantRequest) {
	t.Helper()
	profile, request := directScopeFixture(t)
	profile.AuthMode, request.Endpoint.AuthMode = vaultkv.AuthProtectedOAuth, vaultkv.AuthProtectedOAuth
	request.Access.Actor.ClientID, request.Target.Version = "vault-portal", 2
	return &projectionAuthorityFixture{t: t}, profile, request
}

func (f *projectionAuthorityFixture) setup(t *testing.T, profile Profile, request vaultkv.GrantRequest) (ProjectionCandidateRequest, ProjectionCandidate) {
	t.Helper()
	setScopeFixturePath(t, &request)
	scope, err := Derive(request, profile)
	if err != nil {
		t.Fatal(err)
	}
	address := scopeAddress(scope)
	f.item = &store.VaultItem{Address: address, Kind: scope.Kind, ID: scope.ResourceID, Version: request.Target.Version,
		Path: scope.VaultPath, SourceVersion: scope.RegistrationSourceVersion, Keys: []string{"private-key-name"}}
	if isScopeMutation(scope.Purpose) {
		f.intent = store.VaultGrantIntent{State: store.VaultIntentPending, RegistrationSourceVersion: scope.RegistrationSourceVersion,
			Pending: &store.VaultIntent{Address: address, Kind: scope.Kind, ItemID: scope.ResourceID, ID: scope.IntentID,
				State: store.VaultIntentPending, Action: scopeMutations[scope.RPC].Action, Path: scope.VaultPath,
				Version: request.Target.Version, ExpectedVersion: request.Access.ExpectedVersion, Nonce: projectionFixtureNonce,
				OwnerAccountID: address.AccountID, Actor: store.Creator{SubjectID: scope.SubjectID, SubjectKind: "user", ClientID: "portal"}}}
	}
	candidate := projectionCandidateFromScope(scope)
	f.request = ProjectionCandidateRequest{InstallationID: scope.InstallationID, ProfileDigest: scope.VaultProfileDigest,
		AttemptID: scope.AttemptID, Scope: candidate.Scope}
	return f.request, candidate
}

func (f *projectionAuthorityFixture) authority(t *testing.T, profile Profile) *ProjectionAuthority {
	t.Helper()
	authority, err := NewProjectionAuthority(ProjectionAuthorityConfig{Profile: profile, ModelRevision: "12",
		ModelDigest: issuerTestDigest("model"), ClientBindings: map[string]string{"portal": "vault-portal", "other-primary": "other-vault"}},
		f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

func (f *projectionAuthorityFixture) ReadVaultGrantItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemVersions = append(f.itemVersions, version)
	if f.readError != nil {
		return nil, f.readError
	}
	if address != f.item.Address || kind != f.item.Kind || id != f.item.ID {
		return nil, store.ErrNotFound
	}
	item := *f.item
	return &item, nil
}

func (f *projectionAuthorityFixture) ReadVaultGrantIntent(_ context.Context, address store.Address, kind, id, intent string) (store.VaultGrantIntent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.intentReads++
	if f.readError != nil {
		return store.VaultGrantIntent{}, f.readError
	}
	if address != f.intent.Pending.Address || kind != f.intent.Pending.Kind || id != f.intent.Pending.ItemID || intent != f.intent.Pending.ID {
		return store.VaultGrantIntent{}, store.ErrNotFound
	}
	return f.intent, nil
}

func (f *projectionAuthorityFixture) CheckRegistration(_ context.Context, query RegistrationQuery) (RegistrationFact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fact := RegistrationFact{Query: query, ModelRevision: query.ModelRevision, ModelDigest: query.ModelDigest, Registered: !f.unregistered}
	if f.wrongModel {
		fact.ModelDigest = issuerTestDigest("wrong model")
	}
	object := "iori_" + f.request.Scope.Kind + ":" + f.request.Scope.ResourceID
	if strings.Contains(f.request.Scope.RPC, "/Create") {
		object = "iori_environment:" + f.request.Scope.EnvironmentID
	}
	if query.Address != f.item.Address || query.Object != object || query.SourceVersion != f.item.SourceVersion {
		f.t.Errorf("registration saw different coordinates: %+v", query)
	}
	return fact, nil
}

func (f *projectionAuthorityFixture) CheckSubject(_ context.Context, subject, object, relation string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if subject != f.request.Scope.SubjectID ||
		(object != "iori_"+f.item.Kind+":"+f.item.ID && object != "iori_environment:"+f.item.Address.EnvironmentID) {
		f.t.Errorf("IAM saw different coordinates: %q %q %q", subject, object, relation)
	}
	f.checks = append(f.checks, Authorization{Object: object, Relation: relation})
	if f.duringCheck != nil {
		f.duringCheck()
		f.duringCheck = nil
	}
	return f.denyRelation != relation, f.iamError
}
