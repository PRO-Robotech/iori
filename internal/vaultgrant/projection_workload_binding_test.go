// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// The signed workload identity and resource question are known to the
// operator. These independent fixtures keep correlation stable across clients.
const (
	configDenialRef = "sha256:3ba7415034d2489157add53f9f8fd7d2bc844f55518d4af69ca08dd88ae9a6ff"
	secretDenialRef = "sha256:adb571d9d2108718d2a6d43b3e4cf53350f3c951b325ffdd526844070eff856b"
)

func TestRuntimeBindingDenialMatchesOnlyOneEnrolledSubjectAndQuestion(t *testing.T) {
	f, input, profile := runtimeBindingFixtureFor(t)
	authority := f.authority(t, profile)
	for relation, expected := range map[string]string{"v_usesecret": secretDenialRef, "v_useconfig": configDenialRef} {
		f.deny = relation
		allowed, ref, err := authority.authorizeRuntimeBindings(t.Context(), input)
		if err != nil || allowed || ref != expected {
			t.Fatalf("%s denial = %t, %q, %v", relation, allowed, ref, err)
		}
	}
	resource := runtimeBindingResource{kind: "config", id: input.Bindings[2].ResourceID, version: 3}
	for _, change := range []func(*RuntimeBindingRequest, *runtimeBindingResource){
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) { r.Scope.AccountID = "other" },
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) { r.Scope.ClusterID = "other" },
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) {
			r.Scope.ApplicationID = "iap-123456789abcdefgh"
		},
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) {
			r.Scope.EnvironmentID = "ien-023456789abcdefgh"
		},
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) { r.Scope.AssignmentGeneration = "5" },
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) { r.Scope.Revision = "3" },
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) {
			r.Scope.ServiceAccountUID = r.Scope.NamespaceUID
		},
		func(r *RuntimeBindingRequest, _ *runtimeBindingResource) { r.SubjectID = "service_account:other" },
		func(_ *RuntimeBindingRequest, q *runtimeBindingResource) { q.version++ },
		func(_ *RuntimeBindingRequest, q *runtimeBindingResource) { q.id = "icf-123456789abcdefgh" },
	} {
		r, q := input, resource
		change(&r, &q)
		if r.denialRef(q) == configDenialRef {
			t.Fatal("a different scope, subject or resource matched the original denial")
		}
	}
}

func TestRuntimeBindingAuthorityChecksCompleteExactWorkloadSet(t *testing.T) {
	f, q, profile := runtimeBindingFixtureFor(t)
	allowed, denial, err := f.authority(t, profile).authorizeRuntimeBindings(t.Context(), q)
	if err != nil || !allowed || denial != "" {
		t.Fatalf("exact sealed bindings = %t, %v", allowed, err)
	}
	secret, config := q.Bindings[0], q.Bindings[2]
	if len(f.checks) != 2 || !slices.Contains(f.checks, Authorization{Object: "iori_secret:" + secret.ResourceID, Relation: "v_usesecret"}) ||
		!slices.Contains(f.checks, Authorization{Object: "iori_config:" + config.ResourceID, Relation: "v_useconfig"}) {
		t.Fatalf("wrong workload IAM questions: %+v", f.checks)
	}
	if f.reads[secret.ResourceID] != 2 || f.reads[config.ResourceID] != 2 || len(f.registrations) != 2 {
		t.Fatalf("resource versions and registrations read incorrectly: %+v, %+v", f.reads, f.registrations)
	}
}

func TestRuntimeBindingAuthorityClosesTheWholeSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*runtimeBindingFixture, *RuntimeBindingRequest)
		err  error
	}{
		{"unknown key", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Bindings[1].Key = "unpublished" }, nil},
		{"missing version", func(f *runtimeBindingFixture, q *RuntimeBindingRequest) { delete(f.items, q.Bindings[2].ResourceID) }, nil},
		{"IAM denied", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.deny = "v_useconfig" }, nil},
		{"denied and changed during IAM check", func(f *runtimeBindingFixture, q *RuntimeBindingRequest) {
			f.deny = "v_useconfig"
			f.removeDuringCheck = q.Bindings[2].ResourceID
		}, nil},
		{"denied with another missing version", func(f *runtimeBindingFixture, q *RuntimeBindingRequest) {
			f.deny = "v_useconfig"
			delete(f.items, q.Bindings[0].ResourceID)
		}, nil},
		{"multiple denials", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.deny = "all" }, nil},
		{"registration absent", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.unregistered = true }, nil},
		{"WAL unavailable", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.readError = store.ErrWALUnavailable }, vaultkv.ErrUnavailable},
		{"model mismatch", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.wrongModel = true }, vaultkv.ErrUnavailable},
		{"IAM unavailable", func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) {
			f.iamError = errors.New("private backend error")
		}, vaultkv.ErrUnavailable},
		{"physical version", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Bindings[2].PhysicalVersion = "2" }, vaultkv.ErrInvalid},
		{"foreign path", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Bindings[1].Path = q.Bindings[2].Path }, vaultkv.ErrInvalid},
		{"database binding", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Bindings[2].Kind = "database" }, vaultkv.ErrInvalid},
		{"oversized set", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Bindings = slices.Repeat(q.Bindings, maxRuntimeBindings)
		}, vaultkv.ErrInvalid},
		{"missing set", func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Bindings = nil }, vaultkv.ErrInvalid},
		{"removed during IAM check", func(f *runtimeBindingFixture, q *RuntimeBindingRequest) {
			f.removeDuringCheck = q.Bindings[2].ResourceID
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, q, profile := runtimeBindingFixtureFor(t)
			tc.edit(f, &q)
			allowed, denial, err := f.authority(t, profile).authorizeRuntimeBindings(t.Context(), q)
			if (denial != "") != (tc.name == "IAM denied") {
				t.Fatal("only a complete, explicit IAM denial may produce a decision reference")
			}
			if allowed || !errors.Is(err, tc.err) {
				t.Fatalf("unverified binding set = %t, %v, want %v", allowed, err, tc.err)
			}
			if errors.Is(tc.err, vaultkv.ErrInvalid) && len(f.reads) != 0 {
				t.Fatal("invalid binding set reached PostgreSQL")
			}
		})
	}
}

func TestRuntimeBindingWorkloadEnrollmentsPinPrivatePeerAndIdentity(t *testing.T) {
	const proof = "spiffe://test.example/projector/workload-proof"
	const reconciler = "spiffe://test.example/projector/workload-reconcile"
	const other = "spiffe://test.example/projector/other"
	for _, tc := range []struct {
		name, peer string
		edit       func(*runtimeBindingFixture, *RuntimeBindingRequest)
		want       bool
		err        error
		noReads    bool
	}{
		{"proof", proof, nil, true, nil, false},
		{"reconciler", reconciler, nil, true, nil, false},
		{"different peer", other, nil, false, vaultkv.ErrUnavailable, true},
		{"other Environment", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Scope.EnvironmentID = "ien-923456789abcdefgh"
		}, false, vaultkv.ErrUnavailable, true},
		{"other cluster", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Scope.ClusterID = "other" }, false, vaultkv.ErrUnavailable, true},
		{"other component", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.Scope.ComponentID = "other" }, false, vaultkv.ErrUnavailable, true},
		{"other namespace UID", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Scope.NamespaceUID = q.Scope.ServiceAccountUID
		}, false, vaultkv.ErrUnavailable, true},
		{"other service account UID", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Scope.ServiceAccountUID = q.Scope.NamespaceUID
		}, false, vaultkv.ErrUnavailable, true},
		{"other service account", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.SubjectID = "service_account:other"
		}, false, vaultkv.ErrUnavailable, true},
		{"other client", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) { q.ClientID = "other" }, false, vaultkv.ErrUnavailable, true},
		{"other plan profile", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Scope.ProfileDigest = issuerTestDigest("other workload profile")
		}, false, vaultkv.ErrUnavailable, true},
		{"other Vault namespace", proof, func(_ *runtimeBindingFixture, q *RuntimeBindingRequest) {
			q.Scope.VaultNamespace = "elsewhere"
		}, false, vaultkv.ErrUnavailable, true},
		{"denied decision", proof, func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) { f.deny = "v_useconfig" }, false, nil, false},
		{"WAL unavailable", proof, func(f *runtimeBindingFixture, _ *RuntimeBindingRequest) {
			f.readError = store.ErrWALUnavailable
		}, false, vaultkv.ErrUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, q, profile := runtimeBindingFixtureFor(t)
			observed := make(chan string, 2)
			handler, err := NewProjectionAuthorityHandler(f.authority(t, profile), ProjectionAuthorityHandlerConfig{
				ObserveUseDenial: func(ref string) { observed <- ref },
				CallerURIs:       []string{proof, reconciler, other}, Timeout: maxWindow,
				Projects:               []RoleProject{{AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID}},
				WorkloadEnrollments:    []RuntimeBindingEnrollment{{Identity: q.identity(), CallerURIs: []string{proof, reconciler}}},
				WorkloadVaultNamespace: q.Scope.VaultNamespace,
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(f, &q)
			}
			transport := roleOwnerTestTLSClient(t, tc.peer, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != RuntimeBindingPath || r.Header.Get("Authorization") != "" {
					t.Error("binding authority received a different path or an OAuth credential")
				}
				handler.ServeHTTP(w, r)
			})
			client, err := NewRuntimeBindingClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			allowed, err := client.AuthorizeRuntimeBindings(t.Context(), q)
			if allowed != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("runtime binding decision = %t, %v, want %t, %v", allowed, err, tc.want, tc.err)
			}
			if tc.name == "denied decision" {
				if len(observed) != 1 || <-observed != configDenialRef {
					t.Fatal("missing or incorrect reference for the exact denied version")
				}
			} else if len(observed) != 0 {
				t.Fatal("logged IAM denial for a different decision")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if tc.noReads && (len(f.reads) != 0 || len(f.checks) != 0) {
				t.Fatal("unenrolled peer or identity reached the authorities")
			}
		})
	}
}

func TestRuntimeBindingClientBindsDecisionToTheWholeRequest(t *testing.T) {
	_, query, _ := runtimeBindingFixtureFor(t)
	packet := runtimeBindingPacket{Version: projectionAuthorityVersion, RuntimeBindingRequest: query}
	request, err := projectionAuthorityJSON(packet)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := projectionAuthorityJSON(runtimeBindingReply{Version: packet.Version, AttemptID: packet.AttemptID,
		RequestDigest: taggedSHA256(request), Result: projectionAuthorityEligible})
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	})
	client, err := NewRuntimeBindingClient(transport)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, err := client.AuthorizeRuntimeBindings(t.Context(), query); !allowed || err != nil {
		t.Fatalf("exact answer = %t, %v", allowed, err)
	}
	query.Bindings = query.Bindings[:2]
	if allowed, err := client.AuthorizeRuntimeBindings(t.Context(), query); allowed || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatalf("answer for another binding set = %t, %v", allowed, err)
	}
}

func TestRuntimeBindingPeerCannotReadD5Candidates(t *testing.T) {
	const workloadPeer = "spiffe://test.example/projector/workload"
	const d5Peer = "spiffe://test.example/projector/ordinary"
	const reconciler = "spiffe://test.example/projector/reconciler"
	f, q, profile := runtimeBindingFixtureFor(t)
	a := f.authority(t, profile)
	a.pending = &pendingProjectionFixture{}
	cfg := ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{workloadPeer, d5Peer, reconciler}, Timeout: maxWindow,
		Projects:       []RoleProject{{AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID}},
		ReconcilerURIs: []string{reconciler},
		PendingEnrollments: []ProjectionIntentEnrollment{{
			AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID, ApplicationID: q.Scope.ApplicationID, EnvironmentID: q.Scope.EnvironmentID,
			SubjectID: q.SubjectID, PrimaryClientID: "portal",
		}},
		WorkloadEnrollments:    []RuntimeBindingEnrollment{{Identity: q.identity(), CallerURIs: []string{workloadPeer}}},
		WorkloadVaultNamespace: q.Scope.VaultNamespace,
	}
	handler, err := NewProjectionAuthorityHandler(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ReconcilerURIs = []string{workloadPeer}
	if overlapping, err := NewProjectionAuthorityHandler(a, cfg); overlapping != nil || err == nil {
		t.Fatal("a workload-only peer was also enrolled for pending D5 discovery")
	}
	binding := q.Bindings[0]
	input := ProjectionCandidateRequest{InstallationID: q.InstallationID, ProfileDigest: q.VaultProfileDigest, AttemptID: q.AttemptID,
		Scope: ProjectionCandidateSelector{AccountID: q.Scope.AccountID, ProjectID: q.Scope.ProjectID, ApplicationID: q.Scope.ApplicationID,
			EnvironmentID: q.Scope.EnvironmentID, SubjectID: q.SubjectID, ClientID: "vault-portal", ResourceID: binding.ResourceID,
			ResourceVersion: binding.Version, Kind: binding.Kind, RPC: ioriv1.SecretService_ReadValue_FullMethodName, Purpose: vaultkv.PurposeRead}}
	for _, test := range []struct {
		name, peer, token string
		want              bool
	}{
		{name: "ordinary D5 peer", peer: d5Peer, want: true},
		{name: "workload peer", peer: workloadPeer},
		{name: "unexpected Vault token", peer: d5Peer, token: "synthetic-unexpected-token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.mu.Lock()
			before := f.reads[binding.ResourceID]
			f.mu.Unlock()
			transport := roleOwnerTestTLSClient(t, test.peer, func(w http.ResponseWriter, r *http.Request) {
				if test.token != "" {
					r.Header.Set("X-Vault-Token", test.token)
				}
				handler.ServeHTTP(w, r)
			})
			client, err := NewProjectionAuthorityClient(transport)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ReadCandidate(t.Context(), input)
			if test.want {
				if err != nil || got == nil {
					t.Fatalf("ordinary D5 request = %+v, %v", got, err)
				}
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if got != nil || !errors.Is(err, vaultkv.ErrUnavailable) || f.reads[binding.ResourceID] != before {
				t.Fatalf("forbidden D5 request reached the authority: %+v, %v", got, err)
			}
		})
	}
}

type runtimeBindingFixture struct {
	t                 *testing.T
	mu                sync.Mutex
	items             map[string]store.VaultItem
	reads             map[string]int
	checks            []Authorization
	registrations     []RegistrationQuery
	subject           string
	deny              string
	unregistered      bool
	wrongModel        bool
	readError         error
	iamError          error
	removeDuringCheck string
}

func runtimeBindingFixtureFor(t *testing.T) (*runtimeBindingFixture, RuntimeBindingRequest, Profile) {
	t.Helper()
	profile, req := directScopeFixture(t)
	profile.AuthMode = vaultkv.AuthProtectedOAuth
	scope := workloaddelivery.Scope{
		InstallationID: profile.InstallationID, ClusterID: "cluster-a", ComponentID: "component-a", ProfileID: "workload-a",
		AccountID: req.Target.AccountID, ProjectID: req.Target.ProjectID, ApplicationID: req.Target.ApplicationID, EnvironmentID: req.Target.EnvironmentID,
		NamespaceUID: "190208ba-3877-448b-a182-258cbe522261", ServiceAccountUID: "190208ba-3877-448b-a182-258cbe522262",
		AssignmentGeneration: "4", Revision: "2", LaunchPlanDigest: issuerTestDigest("plan"), ProfileDigest: issuerTestDigest("workload"),
		VaultNamespace: "namespace",
	}
	input := RuntimeBindingRequest{InstallationID: profile.InstallationID, VaultProfileDigest: profile.VaultProfileDigest,
		AttemptID: req.AttemptID, Scope: scope, SubjectID: "service_account:workload-a", ClientID: "vault-runtime"}
	f := &runtimeBindingFixture{t: t, subject: input.SubjectID, reads: make(map[string]int), items: make(map[string]store.VaultItem)}
	add := func(kind vaultkv.Kind, id string, version int64, keys ...string) {
		t.Helper()
		req.Target.Kind, req.Target.ResourceID, req.Target.Version = kind, id, version
		setScopeFixturePath(t, &req)
		f.items[id] = store.VaultItem{Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
			ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}, Kind: string(kind), ID: id,
			Version: version, Path: req.Path, SourceVersion: "2026-11-20T01:02:03Z", Keys: keys}
		for _, key := range keys {
			input.Bindings = append(input.Bindings, RuntimeBinding{Kind: string(kind), ResourceID: id, Version: decimal(version),
				Key: key, Path: profile.KVMount + "/data/" + req.Path, PhysicalVersion: "1"})
		}
	}
	add(vaultkv.KindSecret, "ise-0123456789abcdefg", 4, "key-a", "key-b")
	add(vaultkv.KindConfig, "icf-0123456789abcdefg", 3, "key-c")
	return f, input, profile
}

func (f *runtimeBindingFixture) authority(t *testing.T, profile Profile) *ProjectionAuthority {
	t.Helper()
	a, err := NewProjectionAuthority(ProjectionAuthorityConfig{Profile: profile, ModelRevision: "12",
		ModelDigest: issuerTestDigest("model"), ClientBindings: map[string]string{"portal": "vault-portal"}}, f, f, f)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (*runtimeBindingFixture) ReadVaultGrantIntent(context.Context, store.Address, string, string, string) (store.VaultGrantIntent, error) {
	return store.VaultGrantIntent{}, errors.New("runtime binding consulted a write intent")
}

func (f *runtimeBindingFixture) ReadVaultGrantItem(_ context.Context, address store.Address, kind, id string, version int64) (*store.VaultItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads[id]++
	if f.readError != nil {
		return nil, f.readError
	}
	item, exists := f.items[id]
	if !exists {
		return nil, store.ErrNotFound
	}
	if item.Address != address || item.Kind != kind || item.Version != version {
		f.t.Errorf("read a different workload binding version: %s %s %d", kind, id, version)
	}
	return &item, nil
}

func (f *runtimeBindingFixture) CheckRegistration(_ context.Context, query RegistrationQuery) (RegistrationFact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registrations = append(f.registrations, query)
	if query.SourceVersion != "2026-11-20T01:02:03Z" || query.ModelRevision != "12" || query.ModelDigest != issuerTestDigest("model") {
		f.t.Errorf("registration check lost its source or model: %+v", query)
	}
	fact := RegistrationFact{Query: query, ModelRevision: query.ModelRevision, ModelDigest: query.ModelDigest, Registered: !f.unregistered}
	if f.wrongModel {
		fact.ModelDigest = issuerTestDigest("changed model")
	}
	return fact, nil
}

func (f *runtimeBindingFixture) CheckSubject(_ context.Context, subject, object, relation string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if subject != f.subject {
		f.t.Errorf("checked another workload subject: %q", subject)
	}
	f.checks = append(f.checks, Authorization{Object: object, Relation: relation})
	if object == "iori_config:"+f.removeDuringCheck {
		delete(f.items, f.removeDuringCheck)
	}
	return relation != f.deny && f.deny != "all", f.iamError
}
