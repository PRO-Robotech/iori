// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseOfferObservationExpiresAndRevokes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var readiness databaseOfferReadiness
		owner, cancel := context.WithCancel(t.Context())
		defer cancel()
		assertUnavailable := func(ctx context.Context) {
			t.Helper()
			if until, err := readiness.read(ctx); !until.IsZero() || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("offer survived absent, stale, failed, or cancelled evidence: %v %v", until, err)
			}
		}
		assertUnavailable(t.Context())
		started := time.Now()
		confirm := func(context.Context) (time.Time, error) {
			time.Sleep(50 * time.Millisecond)
			return time.Now().Add(time.Minute), nil
		}
		readiness.refresh(owner, confirm)
		until, err := readiness.read(t.Context())
		if err != nil || !until.Equal(started.Add(3*time.Second)) {
			t.Fatalf("observation did not expire three seconds after it started: %v %v", until, err)
		}
		time.Sleep(time.Until(until))
		assertUnavailable(t.Context())
		readiness.refresh(owner, confirm)
		readiness.refresh(owner, func(context.Context) (time.Time, error) {
			return time.Time{}, dborderowner.ErrDenied
		})
		assertUnavailable(t.Context())
		readiness.refresh(owner, confirm)
		cancel()
		assertUnavailable(t.Context())
	})
}

func TestDatabaseOfferObservationRefreshesBeforeExpiryWithSlowChecks(t *testing.T) {
	for _, work := range []time.Duration{300 * time.Millisecond, 1500 * time.Millisecond, 1800 * time.Millisecond, 2100 * time.Millisecond} {
		t.Run(work.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var readiness databaseOfferReadiness
				owner, cancel := context.WithCancel(t.Context())
				starts := make(chan time.Time, 32)
				var active atomic.Int32
				done := make(chan struct{})
				go func() {
					defer close(done)
					readiness.run(owner, func(ctx context.Context) (time.Time, error) {
						if running := active.Add(1); running > 3 || work < time.Second && running > 1 {
							t.Errorf("unexpected number of checks for %v: %d", work, running)
						}
						defer active.Add(-1)
						starts <- time.Now()
						time.Sleep(work)
						until, _ := ctx.Deadline()
						return until, ctx.Err()
					}, nil)
				}()
				defer func() {
					cancel()
					<-done
				}()

				synctest.Wait()
				time.Sleep(work)
				for range 240 {
					synctest.Wait()
					if _, err := readiness.read(t.Context()); err != nil {
						t.Fatalf("freshness lapsed between checks at %v: %v", time.Now(), err)
					}
					time.Sleep(25 * time.Millisecond)
				}
				cancel()
				<-done
				close(starts)
				var recorded []time.Time
				for start := range starts {
					recorded = append(recorded, start)
				}
				slices.SortFunc(recorded, time.Time.Compare)
				if len(recorded) < 4 {
					t.Fatalf("test did not observe repeated refreshes: %v", recorded)
				}
				minimum := 750 * time.Millisecond
				if work < time.Second {
					minimum = 2 * time.Second
				}
				for i := 1; i < len(recorded); i++ {
					if gap := recorded[i].Sub(recorded[i-1]); gap < minimum {
						t.Fatalf("refreshes began too frequently: %v apart", gap)
					}
				}
			})
		})
	}
}

func TestDatabaseOfferComponentFailureRevokesConcurrentSuccesses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var readiness databaseOfferReadiness
		ctx := t.Context()
		fresh := func(context.Context) (time.Time, error) { return time.Now().Add(time.Minute), nil }
		readiness.refresh(ctx, fresh)
		failRegistry := make(chan struct{})
		releaseCheck := make(chan struct{})
		registryFailed := make(chan struct{})
		olderCheck := readiness.checkComponents(func(context.Context) error {
			<-failRegistry
			return dborderowner.ErrDenied
		}, func(ctx context.Context) (time.Time, error) {
			<-ctx.Done()
			close(registryFailed)
			<-releaseCheck
			return time.Time{}, ctx.Err()
		}, fresh)
		go readiness.refresh(ctx, olderCheck)
		synctest.Wait()
		readiness.refresh(ctx, fresh)
		finishPending := make(chan struct{})
		go readiness.refresh(ctx, func(ctx context.Context) (time.Time, error) {
			<-finishPending
			return fresh(ctx)
		})
		synctest.Wait()
		close(failRegistry)
		<-registryFailed
		if _, err := readiness.read(ctx); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Error("a component failure left the newer completed result visible")
		}
		close(finishPending)
		synctest.Wait()
		if _, err := readiness.read(ctx); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Error("a check in progress at the time of failure restored readiness")
		}
		readiness.refresh(ctx, fresh)
		close(releaseCheck)
		synctest.Wait()
		if _, err := readiness.read(ctx); err != nil {
			t.Errorf("a sibling of the same failed check erased fresh evidence: %v", err)
		}
	})
}

func TestDatabaseOfferOlderSuccessCannotReplaceNewerProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var readiness databaseOfferReadiness
		ctx := t.Context()
		finishOlder := make(chan struct{})
		go readiness.refresh(ctx, func(context.Context) (time.Time, error) {
			<-finishOlder
			return time.Now().Add(time.Minute), nil
		})
		synctest.Wait()
		until := time.Now().Add(time.Second)
		readiness.refresh(ctx, func(context.Context) (time.Time, error) { return until, nil })
		close(finishOlder)
		synctest.Wait()
		if got, err := readiness.read(ctx); err != nil || !got.Equal(until) {
			t.Errorf("older success replaced a newer, shorter proof: %v %v", got, err)
		}
	})
}

func TestDatabaseOfferObservationRevokesAtAttemptDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var readiness databaseOfferReadiness
		finish := make(chan struct{})
		defer close(finish)
		go readiness.refresh(t.Context(), func(ctx context.Context) (time.Time, error) {
			<-ctx.Done()
			<-finish
			return time.Time{}, ctx.Err()
		})
		synctest.Wait()
		time.Sleep(2 * time.Second)
		readiness.refresh(t.Context(), func(context.Context) (time.Time, error) {
			return time.Now().Add(time.Minute), nil
		})
		time.Sleep(time.Second)
		synctest.Wait()
		if _, err := readiness.read(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Errorf("deadline failed to revoke a concurrent result while the probe was still unwinding: %v", err)
		}
	})
}

func TestDatabaseOfferObservationJoinsOverlappingChecksOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var readiness databaseOfferReadiness
		owner, cancel := context.WithCancel(t.Context())
		var active atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			readiness.run(owner, func(ctx context.Context) (time.Time, error) {
				active.Add(1)
				defer active.Add(-1)
				<-ctx.Done()
				return time.Now().Add(time.Minute), nil
			}, nil)
		}()
		synctest.Wait()
		time.Sleep(1700 * time.Millisecond)
		synctest.Wait()
		if active.Load() != 3 {
			t.Errorf("test expected three overlapping checks, got %d", active.Load())
		}
		cancel()
		<-done
		if active.Load() != 0 {
			t.Errorf("observer exited before joining %d ongoing checks", active.Load())
		}
		if _, err := readiness.read(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Errorf("a cancelled check published a result: %v", err)
		}
	})
}

func TestDatabaseOfferCheckKeepsAuthorizationPerSubject(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "iori-test", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	peer := referencemeta.DatabaseOwnerPeer{
		Role: referencemeta.DatabaseDeclarationRole, URI: "spiffe://iori.example/declaration", SPKISHA256: [32]byte{1},
	}
	version := time.Unix(1700000000, 567000).UTC()
	var readiness databaseOfferReadiness
	var providerCalls int
	a, err := dborderowner.NewEnvironmentOffers(dborderowner.EnvironmentOfferConfig{
		InstallationID: scope.InstallationID, DeclarationPeers: []referencemeta.DatabaseOwnerPeer{peer},
		Registered: func(_ context.Context, address store.Address, at time.Time) (bool, error) {
			return address == scope.Address && at.Equal(version), nil
		},
		CheckSubject: func(_ context.Context, subject, object, relation string) (bool, error) {
			if object != "iori_environment:"+scope.Address.EnvironmentID {
				t.Fatalf("unexpected authorization object %s", object)
			}
			return subject == "user:allowed" || relation == "v_writespec", nil
		},
		Ready: func(ctx context.Context) error {
			_, err := readiness.read(ctx)
			return err
		},
		Probe: readiness.boundProbe(func(_ context.Context, asked dborderowner.Scope, class string) (time.Time, error) {
			providerCalls++
			if asked != scope || class != spec.DatabaseClassPostgresSmall {
				t.Fatalf("unexpected provider request %v, %s", asked, class)
			}
			return time.Now().Add(time.Minute), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	query := referencemeta.DatabaseOfferCheck{
		InstallationID: scope.InstallationID, Address: scope.Address, EnvironmentVersion: version, Peer: peer,
		RPC: ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, Class: spec.DatabaseClassPostgresSmall,
		Actor: referencemeta.DatabaseDeclarationActor{
			SubjectID: "user:allowed", ClientID: "client", ACRLevel: 1, ExpiresAt: time.Now().Add(time.Minute).Truncate(time.Second),
		},
	}
	until := time.Now().Add(time.Second)
	readiness.refresh(t.Context(), func(context.Context) (time.Time, error) { return until, nil })
	if offer, err := a.CheckDatabaseOffer(t.Context(), query); err != nil || !offer.Available || !offer.ExpiresAt.Equal(until) {
		t.Fatalf("authorized caller did not receive its own bounded offer: %+v %v", offer, err)
	}
	query.Actor.SubjectID = "user:denied"
	if offer, err := a.CheckDatabaseOffer(t.Context(), query); err != nil || offer.Available || providerCalls != 1 {
		t.Fatalf("the ready installation bypassed IAM for another caller: %+v %v", offer, err)
	}
	query.Actor.SubjectID = "user:allowed"
	query.EnvironmentVersion = version.Add(time.Microsecond)
	if offer, err := a.CheckDatabaseOffer(t.Context(), query); err != nil || offer.Available || providerCalls != 1 {
		t.Fatalf("the ready installation bypassed the current environment version: %+v %v", offer, err)
	}
}

func TestDatabaseOfferDirectoryProofBoundsProvider(t *testing.T) {
	var readiness databaseOfferReadiness
	scope := dborderowner.Scope{InstallationID: "iori-test"}
	until := time.Now().Add(time.Second)
	var calls int
	probe := readiness.boundProbe(func(ctx context.Context, gotScope dborderowner.Scope, class string) (time.Time, error) {
		calls++
		deadline, _ := ctx.Deadline()
		if gotScope != scope || class != spec.DatabaseClassPostgresSmall || !deadline.Equal(until) {
			t.Fatalf("wrong scope, class or local expiry: %v %v %v", gotScope, class, deadline)
		}
		if calls == 2 {
			readiness.revoke()
		}
		return time.Now().Add(time.Minute), nil
	})
	takeOffer := func() (time.Time, error) { return probe(t.Context(), scope, spec.DatabaseClassPostgresSmall) }
	if _, err := takeOffer(); !errors.Is(err, dborderowner.ErrUnavailable) || calls != 0 {
		t.Fatalf("an absent directory observation reached the provider: %d %v", calls, err)
	}
	readiness.refresh(t.Context(), func(context.Context) (time.Time, error) { return until, nil })
	if got, err := takeOffer(); err != nil || !got.Equal(until) {
		t.Fatalf("provider expiry exceeded the local proof: %v %v", got, err)
	}
	if got, err := takeOffer(); !errors.Is(err, dborderowner.ErrUnavailable) || !got.IsZero() || calls != 2 {
		t.Fatalf("a provider response survived revocation of the local proof: %v %d %v", got, calls, err)
	}
}
