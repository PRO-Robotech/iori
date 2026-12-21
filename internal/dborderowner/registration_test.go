// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const registeredTestSA = "sva00000000000000001"

func registeredSourceForTest(scope Scope, request string) string {
	address := scope.Address
	return databaseidentity.SourceID(scope.InstallationID, address.AccountID, address.ProjectID,
		address.ApplicationID, address.EnvironmentID, request)
}

func registeredVersionForTest() time.Time {
	return time.Date(2026, 7, 1, 11, 12, 13, 14_000, time.UTC)
}

func registeredSelectorsForTest(scope Scope) []referencemeta.DatabaseWorkloadSelector {
	notes, reports := registeredSourceForTest(scope, "notes-db"), registeredSourceForTest(scope, "reports-db")
	version := databaseidentity.RegisteredVersion(registeredVersionForTest())
	return []referencemeta.DatabaseWorkloadSelector{
		{Slot: "NOTES_URL", SourceID: notes, Version: version, Key: "dsn"},
		{Slot: "NOTES_CA", SourceID: notes, Version: version, Key: "ca"},
		{Slot: "REPORTS_URL", SourceID: reports, Version: version, Key: "dsn"},
	}
}

func TestCheckDatabaseUseValidatesBatchBeforeLiveIAM(t *testing.T) {
	authority, _ := metadataFixture()
	for _, tc := range []struct {
		name     string
		account  string
		change   func(*[]referencemeta.DatabaseWorkloadSelector)
		deny     bool
		backend  bool
		wantErr  error
		wantCall int
		want     bool
	}{
		{name: "all objects once including two fields on one order", wantCall: 2, want: true},
		{name: "deny the second order", deny: true, wantCall: 2},
		{name: "unavailable second order", backend: true, wantErr: ErrUnavailable, wantCall: 2},
		{name: "foreign subject type", account: "user:operator", wantErr: ErrUnavailable},
		{name: "empty batch", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { *s = nil }, wantErr: ErrUnavailable},
		{name: "invalid source", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].SourceID = "db-*" }},
		{name: "old version format", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].Version = "initial" }},
		{name: "noncanonical version", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].Version = "initial-001" }},
		{name: "conflicting versions for alias", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[1].Version = "initial-1" }},
		{name: "foreign key", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].Key = "password" }},
		{name: "invalid slot", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].Slot = "db-url" }},
		{name: "duplicate slot across orders", change: func(s *[]referencemeta.DatabaseWorkloadSelector) { (*s)[2].Slot = (*s)[0].Slot }},
		{name: "order capacity", change: func(s *[]referencemeta.DatabaseWorkloadSelector) {
			for i := 0; i <= spec.MaxDatabaseRequests; i++ {
				*s = append(*s, referencemeta.DatabaseWorkloadSelector{Slot: fmt.Sprintf("ORDER_%d", i),
					SourceID: registeredSourceForTest(authority.scope, fmt.Sprintf("order-%d", i)), Version: (*s)[0].Version, Key: "dsn"})
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selectors := registeredSelectorsForTest(authority.scope)
			expected := []string{"iori_database:" + selectors[0].SourceID, "iori_database:" + selectors[2].SourceID}
			if tc.change != nil {
				tc.change(&selectors)
			}
			account := tc.account
			if account == "" {
				account = registeredTestSA
			}
			var reads []string
			check := func(_ context.Context, subject, object, relation string) (bool, error) {
				reads = append(reads, object)
				if subject != "service_account:"+registeredTestSA || relation != "v_usedatabase" {
					t.Fatal("database IAM request lost the exact subject or relation")
				}
				if len(reads) == 2 && tc.backend {
					return false, errors.New("provider unavailable")
				}
				return len(reads) != 2 || !tc.deny, nil
			}
			allowed, err := CheckDatabaseUse(t.Context(), check, account, selectors)
			if allowed != tc.want || !errors.Is(err, tc.wantErr) || !slices.Equal(reads, expected[:tc.wantCall]) {
				t.Fatalf("allowed=%t err=%v, %d IAM calls", allowed, err, len(reads))
			}
		})
	}
}

type registeredMetadataTest struct {
	authority   *MetadataAuthority
	publication [2]Publication
	selectors   []referencemeta.DatabaseWorkloadSelector
	events      []string
}

func newRegisteredMetadataTest(t *testing.T) *registeredMetadataTest {
	t.Helper()
	authority, fact := metadataFixture()
	f := &registeredMetadataTest{authority: authority, publication: [2]Publication{fact, fact},
		selectors: registeredSelectorsForTest(authority.scope)}
	f.publication[0].Binding.SourceID = f.selectors[0].SourceID
	f.publication[1].Key.RequestID = "reports-db"
	f.publication[1].Binding.SourceID = f.selectors[2].SourceID
	f.publication[1].Binding.Reference.Path = "database/data/test/reports"
	authority.registered = func(_ context.Context, address store.Address, child string, stamp time.Time) (bool, error) {
		side := f.sourceName(t, child)
		f.events = append(f.events, "child/"+side)
		if address != authority.scope.Address || !stamp.Equal(registeredVersionForTest()) {
			t.Fatal("native registration check lost the exact Environment or registration version")
		}
		return true, nil
	}
	authority.find = func(_ context.Context, scope Scope, source, version string) (Publication, error) {
		side := f.sourceName(t, source)
		f.events = append(f.events, "wal/"+side)
		if scope != authority.scope || version != "initial" {
			t.Fatal("WAL lookup did not use the exact scope and internal publication version")
		}
		if side == "notes" {
			return f.publication[0], nil
		}
		return f.publication[1], nil
	}
	authority.observe = func(_ context.Context, publication Publication) (DatabaseBindingObservation, error) {
		side := f.sourceName(t, publication.Binding.SourceID)
		f.events = append(f.events, "openbao/"+side)
		if publication != f.publication[0] && publication != f.publication[1] {
			t.Fatal("OpenBao did not observe the published source")
		}
		return liveMetadata(publication), nil
	}
	authority.checkSubject = func(_ context.Context, subject, object, relation string) (bool, error) {
		if subject != "service_account:"+registeredTestSA || relation != "v_usedatabase" {
			t.Fatal("usedatabase checked a different principal or relation")
		}
		source, ok := strings.CutPrefix(object, "iori_database:")
		if !ok {
			t.Fatal("usedatabase checked a different object type")
		}
		side := f.sourceName(t, source)
		f.events = append(f.events, "iam/"+side)
		return true, nil
	}
	authority.workload = func(_ context.Context, request referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
		f.events = append(f.events, "approval")
		q, now := request.Query, time.Now().UTC()
		result := DatabaseWorkloadApproval{Scope: q.Scope, ServiceAccountID: q.ServiceAccountID, ClientID: q.ClientID,
			PrepareSpecDigest: q.PrepareSpecDigest, MeasuredAt: now, ExpiresAt: now.Add(time.Second), Vault: authority.vault}
		for _, selector := range q.Selectors {
			slot := ApprovedDatabaseSlot{Selector: selector}
			if !q.Preparing() {
				slot.Reference = f.publication[0].Binding.Reference
				if f.sourceName(t, selector.SourceID) == "reports" {
					slot.Reference = f.publication[1].Binding.Reference
				}
			}
			result.Slots = append(result.Slots, slot)
		}
		return result, nil
	}
	return f
}

func (f *registeredMetadataTest) sourceName(t *testing.T, source string) string {
	t.Helper()
	switch source {
	case f.selectors[0].SourceID:
		return "notes"
	case f.selectors[2].SourceID:
		return "reports"
	default:
		t.Fatal("used a source outside the accepted test orders")
		return ""
	}
}

func (f *registeredMetadataTest) workloadQuery(preparing bool) referencemeta.DatabaseWorkloadCheck {
	a, address := f.authority, f.authority.scope.Address
	scope := workloaddelivery.Scope{InstallationID: a.scope.InstallationID, AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, VaultNamespace: a.vault.Namespace,
		ClusterID: "cluster-a", ComponentID: "web", ProfileID: "profile", ProfileDigest: digest([]byte("profile")),
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", ServiceAccountUID: "5109bf52-d02b-4af5-be60-bf6cefe901b4",
		AssignmentGeneration: "2", Revision: "3"}
	request := referencemeta.DatabaseWorkloadCheck{Query: referencemeta.DatabaseWorkloadQuery{Scope: scope,
		ServiceAccountID: registeredTestSA, ClientID: "soc00000000000000001", Selectors: slices.Clone(f.selectors)}}
	if preparing {
		request.Peer.Role = referencemeta.DatabaseProvisionerRole
		request.Query.PrepareSpecDigest = digest([]byte("spec"))
	} else {
		request.Peer.Role = referencemeta.DatabaseVerifierRole
		request.Query.Scope.LaunchPlanDigest = digest([]byte("launch"))
	}
	return request
}

func TestRegisteredDatabaseMetadataClosesTheEntireWorkloadBatch(t *testing.T) {
	opening := []string{"approval", "iam/notes", "iam/reports", "child/notes", "wal/notes", "openbao/notes",
		"child/reports", "wal/reports", "openbao/reports"}
	closing := []string{"child/notes", "child/reports", "iam/notes", "iam/reports"}
	for _, tc := range []struct {
		name    string
		prepare bool
		change  func(*registeredMetadataTest, *referencemeta.DatabaseWorkloadCheck)
		calls   []string
		wantErr error
		want    int
	}{
		{name: "sealed", calls: append(slices.Clone(opening), closing...), want: 3},
		{name: "preparation", prepare: true, calls: append(slices.Clone(opening), closing...), want: 3},
		{name: "closing IAM withdrawal on another order", calls: append(slices.Clone(opening), closing...),
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				check := f.authority.checkSubject
				f.authority.checkSubject = func(ctx context.Context, subject, object, relation string) (bool, error) {
					allowed, err := check(ctx, subject, object, relation)
					return allowed && (len(f.events) < len(opening)+len(closing)), err
				}
			}},
		{name: "earlier registration replaced during later OpenBao lookup", calls: append(slices.Clone(opening), closing[0]),
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				check := f.authority.registered
				f.authority.registered = func(ctx context.Context, address store.Address, source string, stamp time.Time) (bool, error) {
					current, err := check(ctx, address, source, stamp)
					return current && !(source == f.selectors[0].SourceID && slices.Contains(f.events, "openbao/reports")), err
				}
			}},
		{name: "closing child lookup unavailable", calls: append(slices.Clone(opening), closing[:2]...), wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				check := f.authority.registered
				f.authority.registered = func(ctx context.Context, address store.Address, source string, stamp time.Time) (bool, error) {
					current, err := check(ctx, address, source, stamp)
					if source == f.selectors[2].SourceID && slices.Contains(f.events, "openbao/reports") {
						return false, errors.New("provider unavailable")
					}
					return current, err
				}
			}},
		{name: "unconfirmed registry WAL", calls: opening[:5], wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				find := f.authority.find
				f.authority.find = func(ctx context.Context, scope Scope, source, version string) (Publication, error) {
					_, _ = find(ctx, scope, source, version)
					return Publication{}, ErrUnavailable
				}
			}},
		{name: "WAL has no publication for confirmed child", calls: opening[:5],
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				find := f.authority.find
				f.authority.find = func(ctx context.Context, scope Scope, source, version string) (Publication, error) {
					_, _ = find(ctx, scope, source, version)
					return Publication{}, ErrNotFound
				}
			}},
		{name: "stale public registration version", calls: opening[:4],
			change: func(f *registeredMetadataTest, q *referencemeta.DatabaseWorkloadCheck) {
				old := registeredVersionForTest().Add(-time.Microsecond)
				for i := range q.Query.Selectors[:2] {
					q.Query.Selectors[i].Version = databaseidentity.RegisteredVersion(old)
				}
				f.authority.registered = func(_ context.Context, address store.Address, source string, stamp time.Time) (bool, error) {
					f.events = append(f.events, "child/"+f.sourceName(t, source))
					if address != f.authority.scope.Address || !stamp.Equal(old) {
						t.Fatal("availability lookup replaced the requested native registration version")
					}
					return false, nil
				}
			}},
		{name: "source from another Environment", calls: opening[:5], wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				f.publication[0].Key.Scope.Address.EnvironmentID = "ien-00000000000000001"
			}},
		{name: "publication order differs from registered child", calls: opening[:5], wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				f.publication[0].Key.RequestID = "foreign-order"
			}},
		{name: "invalid source revision", calls: opening[:5], wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				f.publication[0].SourceRevision = "01"
			}},
		{name: "unregistered workload subject", calls: opening[:1], wantErr: ErrUnavailable,
			change: func(_ *registeredMetadataTest, q *referencemeta.DatabaseWorkloadCheck) {
				q.Query.ServiceAccountID = "user:operator"
			}},
		{name: "invalid key in later selector blocks the entire batch", calls: opening[:1],
			change: func(_ *registeredMetadataTest, q *referencemeta.DatabaseWorkloadCheck) {
				q.Query.Selectors[2].Key = "password"
			}},
		{name: "approval omits an exact selector", calls: opening[:1], wantErr: ErrUnavailable,
			change: func(f *registeredMetadataTest, _ *referencemeta.DatabaseWorkloadCheck) {
				approve := f.authority.workload
				f.authority.workload = func(ctx context.Context, q referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
					result, err := approve(ctx, q)
					result.Slots[2].Selector.Key = "ca"
					return result, err
				}
			}},
		{name: "wrong Environment", change: func(_ *registeredMetadataTest, q *referencemeta.DatabaseWorkloadCheck) {
			q.Query.Scope.EnvironmentID = "ien-00000000000000001"
		}},
		{name: "verifier cannot prepare", prepare: true, change: func(_ *registeredMetadataTest, q *referencemeta.DatabaseWorkloadCheck) {
			q.Peer.Role = referencemeta.DatabaseVerifierRole
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRegisteredMetadataTest(t)
			q := f.workloadQuery(tc.prepare)
			if tc.change != nil {
				tc.change(f, &q)
			}
			got, err := f.authority.ReadApprovedDatabaseBindings(t.Context(), q)
			if !errors.Is(err, tc.wantErr) || len(got.Bindings) != tc.want || (tc.want == 0 && got.Bindings != nil) ||
				!slices.Equal(f.events, tc.calls) {
				t.Fatalf("bindings=%d, err=%v, authority order %v", len(got.Bindings), err, f.events)
			}
			for i, binding := range got.Bindings {
				fact := f.publication[0]
				if i == 2 {
					fact = f.publication[1]
				}
				if binding.Selector != q.Query.Selectors[i] || binding.Reference != fact.Binding.Reference ||
					binding.SourceRevision != fact.SourceRevision || binding.SourceDigest != fact.SourceDigest {
					t.Fatalf("incorrect binding at slot %d", i)
				}
			}
		})
	}
}

func TestRegisteredDatabaseDeclarationRechecksActorAndRegistration(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		name := "allowed"
		if revoked {
			name = "revoked after inspection"
		}
		t.Run(name, func(t *testing.T) {
			f := newRegisteredMetadataTest(t)
			policy, request := databaseDeclarationIAMFixture()
			policy.Scope, policy.Enrollments = f.authority.scope, nil
			request.InstallationID = policy.Scope.InstallationID
			request.Actor.AccountID = policy.Scope.Address.AccountID
			request.Queries = nil
			for _, selector := range f.selectors {
				request.Queries = append(request.Queries, service.BindingQuery{Address: policy.Scope.Address, Kind: "database",
					RPC: ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ComponentID: "web", EnvName: selector.Slot,
					Key: selector.Key, Version: selector.Version, SourceID: selector.SourceID})
			}
			calls := 0
			policy.CheckSubject = func(_ context.Context, subject, object, relation string) (bool, error) {
				calls++
				f.events = append(f.events, "actor")
				if subject != request.Actor.SubjectID || object != "iori_environment:"+policy.Scope.Address.EnvironmentID ||
					relation != "v_writespec" {
					t.Fatal("declaration authority changed the original actor or Environment")
				}
				return calls == 1 || !revoked, nil
			}
			var err error
			f.authority.declaration, err = newDatabaseDeclarationIAM(policy, true)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := f.authority.CheckDatabaseDeclarations(t.Context(), request); err != nil || len(got) != len(f.selectors) ||
				!slices.Equal(f.events, []string{"actor", "child/notes", "wal/notes", "openbao/notes",
					"child/reports", "wal/reports", "openbao/reports", "child/notes", "child/reports", "actor"}) {
				t.Fatalf("declaration outcome %v, events %v", err, f.events)
			} else {
				for i, result := range got {
					if result.Query != request.Queries[i] || result.Available == revoked {
						t.Fatalf("incorrect declaration result at slot %d", i)
					}
				}
			}
		})
	}
}

func registeredOfferFixture() (DatabaseDeclarationIAMConfig, referencemeta.DatabaseOfferCheck) {
	policy, request := databaseDeclarationIAMFixture()
	policy.Enrollments = nil
	return policy, referencemeta.DatabaseOfferCheck{InstallationID: request.InstallationID, Peer: request.Peer,
		Actor: request.Actor, Address: policy.Scope.Address,
		RPC: ioriv1.EnvironmentService_ValidateSpec_FullMethodName, Class: spec.DatabaseClassPostgresSmall}
}

func TestRegisteredDatabaseOfferBracketsProviderWithBothPermissions(t *testing.T) {
	prefix := []string{"v_writespec", "v_requestdatabase", "wal", "probe"}
	complete := append(slices.Clone(prefix), "v_writespec", "v_requestdatabase")
	for _, tc := range []struct {
		name     string
		change   func(*referencemeta.DatabaseOfferCheck)
		stop     int
		failWAL  bool
		provider string
		events   []string
		want     bool
		wantErr  error
	}{
		{name: "ValidateSpec", events: complete, want: true},
		{name: "ReplaceSpec", events: complete, want: true,
			change: func(q *referencemeta.DatabaseOfferCheck) {
				q.RPC = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
			}},
		{name: "initial writespec denied", stop: 1, events: prefix[:1]},
		{name: "initial requestdatabase denied", stop: 2, events: prefix[:2]},
		{name: "closing writespec withdrawn", stop: 5, events: complete[:5]},
		{name: "closing requestdatabase withdrawn", stop: 6, events: complete},
		{name: "WAL not confirmed", failWAL: true, events: prefix[:3], wantErr: ErrUnavailable},
		{name: "probe absent", provider: "absent", events: prefix},
		{name: "probe stale", provider: "stale", events: prefix, wantErr: ErrUnavailable},
		{name: "probe unavailable", provider: "unavailable", events: prefix, wantErr: ErrUnavailable},
		{name: "foreign Environment", wantErr: ErrUnavailable,
			change: func(q *referencemeta.DatabaseOfferCheck) { q.Address.EnvironmentID = "ien-00000000000000001" }},
		{name: "foreign installation", wantErr: ErrUnavailable,
			change: func(q *referencemeta.DatabaseOfferCheck) { q.InstallationID = "other" }},
		{name: "wrong peer pin", wantErr: ErrUnavailable,
			change: func(q *referencemeta.DatabaseOfferCheck) { q.Peer.SPKISHA256[0] ^= 1 }},
		{name: "wrong peer role", wantErr: ErrUnavailable,
			change: func(q *referencemeta.DatabaseOfferCheck) { q.Peer.Role = referencemeta.DatabaseProvisionerRole }},
		{name: "foreign actor account",
			change: func(q *referencemeta.DatabaseOfferCheck) { q.Actor.AccountID = "different" }},
		{name: "unsupported class", change: func(q *referencemeta.DatabaseOfferCheck) { q.Class = "postgres-large" }},
		{name: "expired actor", wantErr: access.ErrUnauthenticated,
			change: func(q *referencemeta.DatabaseOfferCheck) { q.Actor.ExpiresAt = time.Unix(10, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, q := registeredOfferFixture()
			if tc.change != nil {
				tc.change(&q)
			}
			var events []string
			expiry := time.Now().UTC().Add(time.Second)
			cfg.CheckSubject = func(ctx context.Context, subject, object, relation string) (bool, error) {
				events = append(events, relation)
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(q.Actor.ExpiresAt) || (len(events) > len(prefix) && deadline.After(expiry)) ||
					subject != q.Actor.SubjectID || object != "iori_environment:"+cfg.Scope.Address.EnvironmentID {
					t.Fatal("offer permission was not scoped to the actor, exact Environment and current deadline")
				}
				return len(events) != tc.stop, nil
			}
			policy, err := newDatabaseDeclarationIAM(cfg, true)
			if err != nil {
				t.Fatal(err)
			}
			probe := withMetadataOfferReadiness(func(context.Context) error {
				events = append(events, "wal")
				if tc.failWAL {
					return ErrUnavailable
				}
				return nil
			}, func(_ context.Context, scope Scope, class string) (time.Time, error) {
				events = append(events, "probe")
				if scope != cfg.Scope || class != q.Class {
					t.Fatal("provider probed the wrong installation, Environment or class")
				}
				switch tc.provider {
				case "absent":
					return time.Time{}, nil
				case "stale":
					return time.Now().Add(-time.Second), nil
				case "unavailable":
					return time.Time{}, errors.New("probe unavailable")
				default:
					return expiry, nil
				}
			})
			offers := &databaseOffers{policy: policy, probe: probe}
			got, err := offers.CheckDatabaseOffer(t.Context(), q)
			if !errors.Is(err, tc.wantErr) || got.Available != tc.want || !slices.Equal(events, tc.events) ||
				(tc.want && !got.ExpiresAt.Equal(expiry)) || (!tc.want && !got.ExpiresAt.IsZero()) {
				t.Fatalf("offer available=%t, expiry=%v, error=%v, calls %v", got.Available, got.ExpiresAt, err, events)
			}
		})
	}
}

func TestRegisteredDatabaseOfferRequiresConfirmedPostgresReadiness(t *testing.T) {
	policy, q := registeredOfferFixture()
	foreign := policy.Scope
	foreign.Address.EnvironmentID = "ien-00000000000000002"
	_, _, db := ownerFixture(t, policy.Scope, foreign)
	vault := vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth}
	wal := new(fixtureWAL)
	reader, err := OpenMetadataReader(t.Context(), db, Config{Scope: policy.Scope, ClusterID: "database",
		NamespaceUID: "5109bf52-d02b-4af5-be60-bf6cefe901b3", Vault: vault, VaultPathPrefix: "database/data/registered"}, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var events []string
	cfg := RegisteredDatabaseConfig{
		DeclarationPeers: policy.Peers,
		Registration: func(context.Context, store.Address, string, time.Time) (bool, error) {
			t.Fatal("an offer cannot pretend an uncreated child already exists")
			return false, nil
		},
		CheckSubject: func(_ context.Context, subject, object, relation string) (bool, error) {
			if subject != q.Actor.SubjectID || object != "iori_environment:"+q.Address.EnvironmentID {
				t.Fatal("readiness did not keep the original actor and Environment")
			}
			events = append(events, relation)
			return true, nil
		},
		Probe: func(_ context.Context, scope Scope, class string) (time.Time, error) {
			if scope != policy.Scope || class != q.Class {
				t.Fatal("probe used a different native provider")
			}
			events = append(events, "probe")
			return time.Now().UTC().Add(time.Second), nil
		},
	}
	authority, offers, err := reader.RegisteredMetadata(cfg, func(context.Context, referencemeta.DatabaseWorkloadCheck) (DatabaseWorkloadApproval, error) {
		t.Fatal("an offer cannot use a workload approval")
		return DatabaseWorkloadApproval{}, nil
	}, func(context.Context, Publication) (DatabaseBindingObservation, error) {
		t.Fatal("an offer cannot read published credentials")
		return DatabaseBindingObservation{}, nil
	})
	if err != nil || authority == nil || offers == nil {
		t.Fatalf("open registered metadata: %v", err)
	}
	wal.unavailable.Store(true)
	got, err := offers.CheckDatabaseOffer(t.Context(), q)
	if !errors.Is(err, ErrUnavailable) || got.Available || !slices.Equal(events, []string{"v_writespec", "v_requestdatabase"}) {
		t.Fatalf("unconfirmed WAL reached probe or closing authorization: availability=%t, err=%v, events=%v", got.Available, err, events)
	}
	wal.unavailable.Store(false)
	events = nil
	got, err = offers.CheckDatabaseOffer(t.Context(), q)
	if err != nil || !got.Available ||
		!slices.Equal(events, []string{"v_writespec", "v_requestdatabase", "probe", "v_writespec", "v_requestdatabase"}) {
		t.Fatalf("confirmed WAL did not verify both grants around the scoped probe: availability=%t, err=%v, events=%v", got.Available, err, events)
	}
}
