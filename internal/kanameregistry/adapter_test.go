// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameregistry

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

const (
	applicationID = "iap-00000000000000001"
	environmentID = "ien-00000000000000002"
	secretID      = "ise-00000000000000003"
	configID      = "icf-00000000000000004"
	version       = "2026-12-04T13:12:11Z"
)

var (
	scope = store.Address{AccountID: "account-1", ProjectID: "project-1", ApplicationID: applicationID, EnvironmentID: environmentID}
	pin   = ModelPin{Revision: "9", Digest: "sha256:" + strings.Repeat("a", 64)}
	now   = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
)

type registrationRead func(context.Context, Query) (Result, error)

func (f registrationRead) CheckRegistration(ctx context.Context, query Query) (Result, error) {
	return f(ctx, query)
}

type reservationRead func(context.Context, string, string) (store.Registration, error)

func (f reservationRead) GetRegistration(ctx context.Context, rpc, id string) (store.Registration, error) {
	return f(ctx, rpc, id)
}

func adapterFor(t *testing.T, read registrationRead, local reservationRead) *Adapter {
	t.Helper()
	if local == nil {
		local = func(context.Context, string, string) (store.Registration, error) {
			t.Fatal("unexpected reservation read")
			return store.Registration{}, nil
		}
	}
	a, err := New(read, local, pin, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return now }
	return a
}

func reserved(address store.Address) store.Registration {
	return store.Registration{
		Address: address, CreatedAt: time.Date(2026, 12, 4, 16, 12, 11, 123, time.FixedZone("UTC+3", 3*60*60)),
		Confirmed: true, ParentConfirmed: true,
	}
}

func envAncestors() []string {
	return []string{"iori_application:" + applicationID, "project:project-1", "account:account-1"}
}

func vaultAncestors() []string {
	return append([]string{"iori_environment:" + environmentID}, envAncestors()...)
}

func observation(query Query) *Snapshot {
	return &Snapshot{
		Object: query.Object, AccountID: query.AccountID, ProjectID: query.ProjectID,
		Ancestors: query.Ancestors, SourceVersion: query.SourceVersion,
		Model: query.Model, ObservedAt: now, Active: true,
	}
}

func TestNewRejectsMissingDependenciesAndInvalidConfiguration(t *testing.T) {
	reader := registrationRead(func(context.Context, Query) (Result, error) { return Result{}, nil })
	local := reservationRead(func(context.Context, string, string) (store.Registration, error) {
		return store.Registration{}, nil
	})
	for _, tc := range []struct {
		name   string
		reader Reader
		local  Reservations
		model  ModelPin
		budget time.Duration
	}{
		{"missing reader", nil, local, pin, time.Second},
		{"typed nil reader", registrationRead(nil), local, pin, time.Second},
		{"missing reservations", reader, nil, pin, time.Second},
		{"typed nil reservations", reader, reservationRead(nil), pin, time.Second},
		{"missing timeout", reader, local, pin, 0},
		{"noncanonical revision", reader, local, ModelPin{Revision: "09", Digest: pin.Digest}, time.Second},
		{"invalid digest", reader, local, ModelPin{Revision: pin.Revision, Digest: "sha256:abc"}, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New(tc.reader, tc.local, tc.model, tc.budget)
			if a != nil || err == nil {
				t.Fatalf("invalid configuration constructed adapter: %v", err)
			}
		})
	}
}

func TestConfirmedReadsExactDurableReservationAndFreshNativeSnapshot(t *testing.T) {
	appScope := scope
	appScope.EnvironmentID = ""
	for _, tc := range []struct {
		name, rpc, id, object string
		address               store.Address
		ancestors             []string
	}{
		{"application", store.ConfirmApplicationRPC, applicationID, "iori_application:" + applicationID, appScope, envAncestors()[1:]},
		{"environment", store.ConfirmEnvironmentRPC, environmentID, "iori_environment:" + environmentID, scope, envAncestors()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localCalls, remoteCalls := 0, 0
			a := adapterFor(t, func(ctx context.Context, query Query) (Result, error) {
				remoteCalls++
				want := Query{Object: tc.object, AccountID: scope.AccountID, ProjectID: scope.ProjectID,
					Ancestors: tc.ancestors, SourceVersion: version, Model: pin, TraceID: query.TraceID}
				if !reflect.DeepEqual(query, want) || query.TraceID == "" || localCalls != remoteCalls {
					t.Fatalf("unexpected query after %d local calls: %+v", localCalls, query)
				}
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Second {
					t.Fatalf("native read deadline = %v, %v", deadline, ok)
				}
				if remoteCalls == 2 {
					return Result{Outcome: MissingOrMismatch}, nil
				}
				return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
			}, func(_ context.Context, rpc, id string) (store.Registration, error) {
				localCalls++
				if rpc != tc.rpc || id != tc.id {
					t.Fatalf("reservation read: %s %s", rpc, id)
				}
				return reserved(tc.address), nil
			})
			check := a.Confirmed
			if tc.name == "application" {
				check = a.ApplicationConfirmed
			}
			for _, want := range []bool{true, false} {
				got, err := check(t.Context(), tc.address)
				if got != want || err != nil {
					t.Fatalf("confirmed = %v, %v, want %v", got, err, want)
				}
			}
			if localCalls != 2 || remoteCalls != 2 {
				t.Fatalf("calls = %d local, %d remote", localCalls, remoteCalls)
			}
		})
	}
}

func TestEnvironmentRequiresExactLocalReservationWithConfirmedParent(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*store.Registration)
		err  error
	}{
		{"local missing", nil, store.ErrNotFound},
		{"local database unavailable", nil, errors.New("database failure")},
		{"different application", func(row *store.Registration) { row.Address.ApplicationID = "iap-00000000000000009" }, nil},
		{"unconfirmed application", func(row *store.Registration) { row.ParentConfirmed = false }, nil},
		{"missing source version", func(row *store.Registration) { row.CreatedAt = time.Time{} }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adapterFor(t, func(context.Context, Query) (Result, error) {
				t.Fatal("local reservation was insufficient for a native read")
				return Result{}, nil
			}, func(context.Context, string, string) (store.Registration, error) {
				row := reserved(scope)
				if tc.edit != nil {
					tc.edit(&row)
				}
				return row, tc.err
			})
			got, err := a.Confirmed(t.Context(), scope)
			if got {
				t.Fatal("local reservation was falsely confirmed")
			}
			switch tc.name {
			case "local database unavailable", "missing source version":
				if apierror.SourceOf(err) != apierror.SourcePostgreSQL {
					t.Fatalf("expected PostgreSQL dependency failure, got %v", err)
				}
			default:
				if err != nil {
					t.Fatalf("expected local absence, got %v", err)
				}
			}
		})
	}
}

func TestPendingEnvironmentStillNeedsNativeReadForWritableRequests(t *testing.T) {
	a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
		if query.Object != "iori_environment:"+environmentID || query.SourceVersion != version {
			t.Fatalf("pending environment query = %+v", query)
		}
		return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
	}, func(context.Context, string, string) (store.Registration, error) {
		row := reserved(scope)
		row.Confirmed = false
		return row, nil
	})
	if found, err := a.Confirmed(t.Context(), scope); !found || err != nil {
		t.Fatalf("pending environment native confirmation = %v, %v", found, err)
	}
	query := vaultgrant.RegistrationQuery{Address: scope, Object: "iori_environment:" + environmentID,
		SourceVersion: version, ModelRevision: pin.Revision, ModelDigest: pin.Digest}
	if fact, err := a.VaultModel().CheckRegistration(t.Context(), query); fact.Registered || err == nil {
		t.Fatalf("pending environment grant fact = %+v, %v", fact, err)
	}
}

func TestConfirmationRejectsIncompleteAndCrossScopeObservations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(Query, *Result)
	}{
		{"empty OK", func(_ Query, result *Result) { *result = Result{} }},
		{"confirmed without observation", func(_ Query, result *Result) { result.Snapshot = nil }},
		{"echo without observation time", func(_ Query, result *Result) { result.Snapshot.ObservedAt = time.Time{} }},
		{"retired object", func(_ Query, result *Result) { result.Snapshot.Active = false }},
		{"before request", func(_ Query, result *Result) { result.Snapshot.ObservedAt = now.Add(-time.Nanosecond) }},
		{"future observation", func(_ Query, result *Result) { result.Snapshot.ObservedAt = now.Add(time.Nanosecond) }},
		{"project as object", func(_ Query, result *Result) { result.Snapshot.Object = "project:project-1" }},
		{"wrong account", func(_ Query, result *Result) { result.Snapshot.AccountID = "other-account" }},
		{"wrong project", func(_ Query, result *Result) { result.Snapshot.ProjectID = "other-project" }},
		{"old source version", func(_ Query, result *Result) { result.Snapshot.SourceVersion = "2026-12-03T13:12:11Z" }},
		{"wrong parent through request slice", func(query Query, result *Result) { query.Ancestors[0] = "iori_application:iap-00000000000000009" }},
		{"wrong ancestor order", func(_ Query, result *Result) {
			chain := result.Snapshot.Ancestors
			chain[0], chain[1] = chain[1], chain[0]
		}},
		{"other model revision", func(_ Query, result *Result) { result.Snapshot.Model.Revision = "10" }},
		{"other model digest", func(_ Query, result *Result) { result.Snapshot.Model.Digest = "sha256:" + strings.Repeat("b", 64) }},
		{"never registered environment", func(_ Query, result *Result) {
			result.Outcome, result.Snapshot.Active, result.Snapshot.HistoryComplete = NeverRegistered, false, true
		}},
		{"mismatch includes other scope", func(_ Query, result *Result) {
			result.Outcome, result.Snapshot.AccountID = MissingOrMismatch, "other-account"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := service.RegistrationQuery{
				Address: scope, Object: "iori_environment:" + environmentID, Ancestors: envAncestors(), SourceVersion: version,
				ModelRevision: pin.Revision, ModelDigest: pin.Digest, TraceID: "request-1",
			}
			read := func(_ context.Context, query Query) (Result, error) {
				if query.TraceID != check.TraceID {
					t.Errorf("trace ID = %q, want %q", query.TraceID, check.TraceID)
				}
				result := Result{Outcome: Confirmed, Snapshot: observation(query)}
				tc.change(query, &result)
				return result, nil
			}
			a := adapterFor(t, read, func(context.Context, string, string) (store.Registration, error) {
				row := reserved(scope)
				row.Confirmed = false
				return row, nil
			})
			got, err := a.CheckRegistration(t.Context(), check)
			if got.Outcome != "" || !errors.Is(err, ErrUnavailable) || apierror.SourceOf(err) != apierror.SourceKaname {
				t.Fatalf("invalid observation gave %+v, %v", got, err)
			}
			if !reflect.DeepEqual(check.Ancestors, envAncestors()) {
				t.Fatalf("native client changed input ancestors: %v", check.Ancestors)
			}
		})
	}
}

func TestConfirmationAllowsPendingReservationAndRejectsWrongSource(t *testing.T) {
	a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
		if query.SourceVersion != version {
			t.Fatalf("wanted durable source, got %q", query.SourceVersion)
		}
		return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
	}, func(context.Context, string, string) (store.Registration, error) {
		row := reserved(scope)
		row.Confirmed = false
		return row, nil
	})
	query := service.RegistrationQuery{
		Address: scope, Object: "iori_environment:" + environmentID, Ancestors: envAncestors(), SourceVersion: version,
		ModelRevision: pin.Revision, ModelDigest: pin.Digest, TraceID: "request-1",
	}
	got, err := a.CheckRegistration(t.Context(), query)
	if err != nil || got.Outcome != service.RegistrationConfirmed || !reflect.DeepEqual(got.RegistrationQuery, query) || got.ObservedAt != now {
		t.Fatalf("valid confirmation = %+v, %v", got, err)
	}
	query.SourceVersion = "2026-12-05T13:12:11Z"
	if got, err := a.CheckRegistration(t.Context(), query); got.Outcome != "" || err == nil {
		t.Fatalf("wrong source gave %+v, %v", got, err)
	}
}

func TestResolveProjectDiscoversAccountFromCompleteNativeProjectObservation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		change      func(*Snapshot)
		wantAccount string
	}{
		{"canonical", nil, "account-1"},
		{"mismatched account", func(s *Snapshot) { s.Ancestors[0] = "account:account-2" }, ""},
		{"mismatched project", func(s *Snapshot) { s.ProjectID = "project-2" }, ""},
		{"synthetic object", func(s *Snapshot) { s.Object = "iori_application:" + applicationID }, ""},
		{"extra source version", func(s *Snapshot) { s.SourceVersion = version }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
				want := Query{Object: "project:project-1", ProjectID: "project-1", Model: pin, TraceID: query.TraceID}
				if !reflect.DeepEqual(query, want) {
					t.Fatalf("project query = %+v", query)
				}
				result := observation(query)
				result.AccountID, result.Ancestors = "account-1", []string{"account:account-1"}
				if tc.change != nil {
					tc.change(result)
				}
				return Result{Outcome: Confirmed, Snapshot: result}, nil
			}, nil)
			got, found, err := a.ResolveProject(t.Context(), "project-1")
			if tc.wantAccount == "" {
				if found || got != (service.ProjectReference{}) || !errors.Is(err, ErrUnavailable) {
					t.Fatalf("invalid project resolution = %+v, %v, %v", got, found, err)
				}
				return
			}
			if err != nil || !found || got.AccountID != tc.wantAccount || got.ProjectID != "project-1" {
				t.Fatalf("project resolved to %+v, %v, %v", got, found, err)
			}
		})
	}
}

func TestVaultRegistrationOutcomesAndGrantModel(t *testing.T) {
	query := service.VaultRegistrationQuery{Address: scope, Kind: "config", ItemID: configID, SourceVersion: version}
	for _, tc := range []struct {
		name    string
		outcome Outcome
		history bool
		want    service.VaultRegistrationState
		err     error
	}{
		{"active", Confirmed, false, service.VaultRegistered, nil},
		{"never registered", NeverRegistered, true, service.VaultPending, nil},
		{"incomplete history", NeverRegistered, false, "", ErrUnavailable},
		{"missing or retired", MissingOrMismatch, false, service.VaultRegistrationAbsent, nil},
		{"peer denied", PermissionDenied, false, "", ErrPermissionDenied},
		{"unavailable", Unavailable, false, "", ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
				if query.Object != "iori_config:"+configID || !reflect.DeepEqual(query.Ancestors, vaultAncestors()) {
					t.Fatalf("config query = %+v", query)
				}
				result := Result{Outcome: tc.outcome}
				if tc.outcome == Confirmed || tc.outcome == NeverRegistered {
					result.Snapshot = observation(query)
					result.Snapshot.Active = tc.outcome == Confirmed
					result.Snapshot.HistoryComplete = tc.history
				}
				return result, nil
			}, nil)
			got, state, err := a.CheckVaultRegistration(t.Context(), query)
			if state != tc.want || !errors.Is(err, tc.err) || (err == nil && got != query) {
				t.Fatalf("vault registration = %+v, %s, %v", got, state, err)
			}
			modelQuery := vaultgrant.RegistrationQuery{Address: query.Address, Object: "iori_config:" + query.ItemID,
				SourceVersion: query.SourceVersion, ModelRevision: pin.Revision, ModelDigest: pin.Digest}
			fact, err := a.VaultModel().CheckRegistration(t.Context(), modelQuery)
			if !errors.Is(err, tc.err) || fact.Registered != (tc.want == service.VaultRegistered) ||
				(err == nil && (fact.Query != modelQuery || fact.ModelRevision != pin.Revision || fact.ModelDigest != pin.Digest)) {
				t.Fatalf("vault registration grant fact = %+v, %v", fact, err)
			}
		})
	}
}

func TestVaultCreateModelChecksEnvironmentVersionFromReservation(t *testing.T) {
	a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
		if query.Object != "iori_environment:"+environmentID || query.SourceVersion != version ||
			!reflect.DeepEqual(query.Ancestors, envAncestors()) {
			t.Fatalf("environment grant query = %+v", query)
		}
		return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
	}, func(_ context.Context, rpc, id string) (store.Registration, error) {
		if rpc != store.ConfirmEnvironmentRPC || id != environmentID {
			t.Fatalf("wrong environment reservation %s %s", rpc, id)
		}
		return reserved(scope), nil
	})
	query := vaultgrant.RegistrationQuery{Address: scope, Object: "iori_environment:" + environmentID,
		SourceVersion: version, ModelRevision: pin.Revision, ModelDigest: pin.Digest}
	fact, err := a.VaultModel().CheckRegistration(t.Context(), query)
	if err != nil || !fact.Registered || fact.Query != query {
		t.Fatalf("create model = %+v, %v", fact, err)
	}
	query.SourceVersion = "2026-12-05T13:12:11Z"
	if fact, err := a.VaultModel().CheckRegistration(t.Context(), query); fact.Registered || err == nil {
		t.Fatalf("wrong environment source gave %+v, %v", fact, err)
	}
}

func TestVaultProjectionChecksApplicationRegistration(t *testing.T) {
	address := scope
	address.EnvironmentID = ""
	row := reserved(address)
	remoteCalls := 0
	a := adapterFor(t, func(_ context.Context, query Query) (Result, error) {
		remoteCalls++
		if query.Object != "iori_application:"+applicationID || query.SourceVersion != version ||
			query.Model != pin || !reflect.DeepEqual(query.Ancestors, envAncestors()[1:]) {
			t.Fatalf("application projection query = %+v", query)
		}
		return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
	}, func(_ context.Context, rpc, id string) (store.Registration, error) {
		if rpc != store.ConfirmApplicationRPC || id != applicationID {
			t.Fatalf("wrong application reservation %s %s", rpc, id)
		}
		return row, nil
	})
	query := vaultgrant.RegistrationQuery{Address: address, Object: "iori_application:" + applicationID,
		SourceVersion: version, ModelRevision: pin.Revision, ModelDigest: pin.Digest}
	model := a.VaultModel()
	if fact, err := model.CheckRegistration(t.Context(), query); err != nil || !fact.Registered || fact.Query != query {
		t.Fatalf("confirmed application gave %+v, %v", fact, err)
	}
	badScope := query
	badScope.Address.EnvironmentID = environmentID
	stale := query
	stale.SourceVersion = "2026-12-05T13:12:11Z"
	for _, mismatched := range []vaultgrant.RegistrationQuery{badScope, stale} {
		if fact, err := model.CheckRegistration(t.Context(), mismatched); fact.Registered || err == nil {
			t.Fatalf("mismatched application query gave %+v, %v", fact, err)
		}
	}
	row.Confirmed = false
	if fact, err := model.CheckRegistration(t.Context(), query); fact.Registered || err == nil {
		t.Fatalf("unconfirmed application gave %+v, %v", fact, err)
	}
	if remoteCalls != 1 {
		t.Fatalf("remote registration checked %d times, want one successful attempt", remoteCalls)
	}
}

func TestNativeCallRejectsSuccessAfterDeadline(t *testing.T) {
	a := adapterFor(t, func(ctx context.Context, query Query) (Result, error) {
		<-ctx.Done()
		return Result{Outcome: Confirmed, Snapshot: observation(query)}, nil
	}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	query := service.VaultRegistrationQuery{Address: scope, Kind: "secret", ItemID: secretID, SourceVersion: version}
	if _, state, err := a.CheckVaultRegistration(ctx, query); state != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired attempt gave %s, %v", state, err)
	}
}
