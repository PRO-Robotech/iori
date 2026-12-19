// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameregistry

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
)

const databaseSource = "db-e22a81dab480a22775ec13a30f2c885c143255ab14fe596bbbd261795c4ba9b2"

var databaseStamp = time.Date(2026, 12, 4, 16, 12, 11, 234567000, time.FixedZone("UTC+3", 3*60*60))

func TestDatabaseEnvironmentRegistrationBeforeFirstSpec(t *testing.T) {
	want := []string{"iori_application:" + applicationID, "project:project-1", "account:account-1"}
	var calls int
	check, err := NewDatabaseEnvironmentRegistration(registrationRead(func(ctx context.Context, q Query) (Result, error) {
		calls++
		if q.Model != pin || q.Object != "iori_environment:"+environmentID || q.SourceVersion != "2026-12-04T13:12:11.234567Z" ||
			q.AccountID != scope.AccountID || q.ProjectID != scope.ProjectID || !slices.Equal(q.Ancestors, want) {
			t.Fatalf("inexact environment registration request: %+v", q)
		}
		if calls == 2 {
			return Result{Outcome: MissingOrMismatch}, nil
		}
		fact := observation(q)
		fact.ObservedAt = time.Now()
		if calls == 3 {
			fact.SourceVersion = "2026-12-04T13:12:11.234566Z"
		}
		return Result{Outcome: Confirmed, Snapshot: fact}, nil
	}), pin, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := check(t.Context(), scope, databaseStamp); !ok || err != nil {
		t.Fatal("valid environment not found", err)
	}
	if ok, err := check(t.Context(), scope, databaseStamp); ok || err != nil {
		t.Fatal("withdrawal was not definitive", err)
	}
	if ok, err := check(t.Context(), scope, databaseStamp); ok || err == nil {
		t.Fatal("accepted another reservation version")
	}
	if ok, err := check(t.Context(), scope, time.Time{}); ok || err == nil || calls != 3 {
		t.Fatal("invalid reservation reached Kaname")
	}
}

func TestDatabaseRegistrationQueriesExactNativeChild(t *testing.T) {
	const version = "2026-12-04T13:12:11.234567Z"
	wantParents := []string{"iori_environment:" + environmentID, "iori_application:" + applicationID, "project:project-1", "account:account-1"}
	parentDeadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(t.Context(), parentDeadline)
	defer cancel()
	calls := 0
	reader := registrationRead(func(ctx context.Context, query Query) (Result, error) {
		calls++
		deadline, bounded := ctx.Deadline()
		if !bounded || !deadline.Before(parentDeadline) {
			t.Error("the native read must use the configured deadline")
		}
		if query.Object != "iori_database:"+databaseSource || query.AccountID != scope.AccountID || query.ProjectID != scope.ProjectID ||
			query.Model != pin || query.SourceVersion != version || !slices.Equal(query.Ancestors, wantParents) ||
			!kanameID.MatchString(query.TraceID) || query.ExpectedNativeCreator != "" {
			t.Fatalf("inexact native database query: %+v", query)
		}
		if calls == 2 {
			return Result{Outcome: MissingOrMismatch}, nil
		}
		fact := observation(query)
		fact.ObservedAt = time.Now()
		return Result{Outcome: Confirmed, Snapshot: fact}, nil
	})
	check, err := NewDatabaseRegistration(reader, pin, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := check(ctx, scope, databaseSource, databaseStamp); !found || err != nil {
		t.Fatalf("confirmed database = %t, %v", found, err)
	}
	if found, err := check(ctx, scope, databaseSource, databaseStamp); found || err != nil || calls != 2 {
		t.Fatalf("missing database after the first read = %t, %v, %d calls", found, err, calls)
	}
}

func TestDatabaseRegistrationRejectsInvalidInputBeforeKaname(t *testing.T) {
	reader := registrationRead(func(context.Context, Query) (Result, error) {
		t.Fatal("invalid database query reached Kaname")
		return Result{}, nil
	})
	for _, tc := range []struct {
		name    string
		address store.Address
		source  string
		stamp   time.Time
	}{
		{"malformed source", scope, "db-" + strings.Repeat("A", 64), databaseStamp},
		{"resource string as source", scope, "iori_database:" + databaseSource, databaseStamp},
		{"empty account", store.Address{ProjectID: scope.ProjectID, ApplicationID: applicationID, EnvironmentID: environmentID}, databaseSource, databaseStamp},
		{"empty project", store.Address{AccountID: scope.AccountID, ApplicationID: applicationID, EnvironmentID: environmentID}, databaseSource, databaseStamp},
		{"wrong application kind", store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: environmentID, EnvironmentID: environmentID}, databaseSource, databaseStamp},
		{"empty environment", store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: applicationID}, databaseSource, databaseStamp},
		{"unknown version", scope, databaseSource, time.Time{}},
		{"submicrosecond version", scope, databaseSource, databaseStamp.Add(time.Nanosecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check, err := NewDatabaseRegistration(reader, pin, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if found, err := check(t.Context(), tc.address, tc.source, tc.stamp); found || !errors.Is(err, ErrUnavailable) || apierror.SourceOf(err) != apierror.SourceKaname {
				t.Fatalf("invalid input = %t, %v", found, err)
			}
		})
	}
}

func TestDatabaseRegistrationRejectsInexactNativeFacts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(Query, *Result)
	}{
		{"confirmed without snapshot", func(_ Query, r *Result) { r.Snapshot = nil }},
		{"inactive native registration", func(_ Query, r *Result) { r.Snapshot.Active = false }},
		{"foreign account", func(_ Query, r *Result) { r.Snapshot.AccountID = "account-2" }},
		{"foreign project", func(_ Query, r *Result) { r.Snapshot.ProjectID = "project-2" }},
		{"wrong resource type", func(_ Query, r *Result) { r.Snapshot.Object = "iori_secret:" + databaseSource }},
		{"wrong source", func(_ Query, r *Result) { r.Snapshot.Object = "iori_database:db-" + strings.Repeat("f", 64) }},
		{"stale receipt", func(_ Query, r *Result) { r.Snapshot.SourceVersion = "2026-12-04T13:12:11.234566Z" }},
		{"different receipt at same second", func(_ Query, r *Result) { r.Snapshot.SourceVersion = "2026-12-04T13:12:11.234568Z" }},
		{"wrong model generation", func(_ Query, r *Result) { r.Snapshot.Model.Revision = "10" }},
		{"wrong digest at same generation", func(_ Query, r *Result) { r.Snapshot.Model.Digest = "sha256:" + strings.Repeat("f", 64) }},
		{"foreign environment", func(q Query, _ *Result) { q.Ancestors[0] = "iori_environment:ien-00000000000000007" }},
		{"foreign application", func(q Query, _ *Result) { q.Ancestors[1] = "iori_application:iap-00000000000000007" }},
		{"foreign project ancestor", func(q Query, _ *Result) { q.Ancestors[2] = "project:project-2" }},
		{"foreign account ancestor", func(q Query, _ *Result) { q.Ancestors[3] = "account:account-2" }},
		{"incomplete chain", func(_ Query, r *Result) { r.Snapshot.Ancestors = r.Snapshot.Ancestors[:3] }},
		{"wrong parent order", func(q Query, _ *Result) { q.Ancestors[0], q.Ancestors[1] = q.Ancestors[1], q.Ancestors[0] }},
		{"unexpected creator witness", func(_ Query, r *Result) { r.Snapshot.NativeCreatorMatched = true }},
		{"missing observation time", func(_ Query, r *Result) { r.Snapshot.ObservedAt = time.Time{} }},
		{"older snapshot", func(_ Query, r *Result) { r.Snapshot.ObservedAt = now.Add(-time.Microsecond) }},
		{"future snapshot", func(_ Query, r *Result) { r.Snapshot.ObservedAt = now.Add(time.Microsecond) }},
		{"mismatch with snapshot", func(_ Query, r *Result) { r.Outcome = MissingOrMismatch }},
		{"never registered with incomplete history", func(_ Query, r *Result) {
			r.Outcome, r.Snapshot.Active = NeverRegistered, false
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := registrationRead(func(_ context.Context, query Query) (Result, error) {
				result := Result{Outcome: Confirmed, Snapshot: observation(query)}
				tc.change(query, &result)
				return result, nil
			})
			a := databaseAdapterAt(t, reader, now)
			if found, err := a.checkDatabase(t.Context(), scope, databaseSource, databaseStamp); found || !errors.Is(err, ErrUnavailable) || apierror.SourceOf(err) != apierror.SourceKaname {
				t.Fatalf("inexact native fact = %t, %v", found, err)
			}
		})
	}
}

func TestDatabaseRegistrationRequiresTheReceiptToPrecedeItsObservation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stamp   time.Time
		wantErr error
	}{
		{"older receipt", databaseStamp, nil},
		{"same microsecond", now, nil},
		{"receipt from the future", now.Add(time.Microsecond), ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := databaseAdapterAt(t, func(_ context.Context, q Query) (Result, error) {
				return Result{Outcome: Confirmed, Snapshot: observation(q)}, nil
			}, now)
			if found, err := a.checkDatabase(t.Context(), scope, databaseSource, tc.stamp); found != (tc.wantErr == nil) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("database observation at %v for version %v = %t, %v", now, tc.stamp, found, err)
			}
		})
	}
}

func TestDatabaseRegistrationHandlesMissingAndCanceledReads(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome Outcome
		wantErr error
	}{
		{"missing or mismatch", MissingOrMismatch, nil},
		{"never registered with complete history", NeverRegistered, nil},
		{"reader denied", PermissionDenied, ErrPermissionDenied},
		{"authority unavailable", Unavailable, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := databaseAdapterAt(t, func(_ context.Context, q Query) (Result, error) {
				r := Result{Outcome: tc.outcome}
				if tc.outcome == NeverRegistered {
					r.Snapshot = observation(q)
					r.Snapshot.Active, r.Snapshot.HistoryComplete = false, true
				}
				return r, nil
			}, now)
			if found, err := a.checkDatabase(t.Context(), scope, databaseSource, databaseStamp); found || !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s = %t, %v", tc.outcome, found, err)
			}
		})
	}
	t.Run("positive reply after cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := databaseAdapterAt(t, func(_ context.Context, q Query) (Result, error) {
			cancel()
			return Result{Outcome: Confirmed, Snapshot: observation(q)}, nil
		}, now)
		if found, err := a.checkDatabase(ctx, scope, databaseSource, databaseStamp); found || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("canceled read = %t, %v", found, err)
		}
	})
}

func databaseAdapterAt(t *testing.T, reader registrationRead, at time.Time) *Adapter {
	t.Helper()
	a, err := newSnapshotReader(reader, pin, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return at }
	return a
}
