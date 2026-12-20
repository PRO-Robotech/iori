// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestActiveWriterPublicationExpiresWithWriterLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newNativeProviderSourceFixture(t)
		scope := f.session.Scope
		sessions, err := newActiveDatabaseWriterSessions(scope.InstallationID)
		if err != nil {
			t.Fatal(err)
		}
		lease, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadline, _ := lease.Deadline()
		base := publicationDirectoryObservation(f)
		release, err := sessions.registerWithPublication(lease, f.session, func(ctx context.Context, key dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if key != base.Publication.Key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrNotFound
			}
			fact := base
			fact.ObservedAt, fact.ValidUntil = time.Now().UTC(), time.Now().Add(2*time.Second).UTC()
			return fact, ctx.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		got, err := sessions.confirmPublication(t.Context(), base.Publication.Key)
		if err != nil || got.Publication != base.Publication || !got.Assignment.ValidUntil.Equal(deadline) {
			t.Fatalf("publication exceeded writer lease: %+v, %v", got, err)
		}
		<-lease.Done()
		if got, err := sessions.confirmPublication(t.Context(), base.Publication.Key); got != (kindidentity.BaoDatabaseDataPKIConfirmation{}) ||
			!errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("expired writer returned a publication: %+v, %v", got, err)
		}
	})
}

func TestActiveWriterRejectsInvalidAndExpiredSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newNativeProviderSourceFixture(t)
		scope := f.session.Scope
		sessions, err := newActiveDatabaseWriterSessions(scope.InstallationID)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		foreign := scope
		foreign.InstallationID = "foreign"
		foreignSession := f.session
		foreignSession.Scope = foreign
		if _, err := sessions.register(ctx, foreignSession); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("registered a foreign writer: %v", err)
		}
		if _, err := sessions.register(ctx, dborderbridge.NativeDatabaseProviderProfileSession{}); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("registered an empty writer: %v", err)
		}
		if _, err := sessions.register(context.Background(), f.session); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("registered a writer without a lease deadline: %v", err)
		}

		f.session.ReadProvider = func(read context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
			if until, _ := read.Deadline(); !until.Equal(deadline) {
				t.Errorf("read deadline = %v, want %v", until, deadline)
			}
			return f.observation, nil
		}
		withdraw, err := sessions.register(ctx, f.session)
		if err != nil {
			t.Fatal(err)
		}
		defer withdraw()
		if _, err := sessions.resolve(t.Context(), foreign); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("resolved a foreign installation: %v", err)
		}
		anotherTenant := scope
		anotherTenant.Address.AccountID = "foreign"
		if _, err := sessions.resolve(t.Context(), anotherTenant); !errors.Is(err, dborderowner.ErrNotFound) {
			t.Fatalf("resolved a foreign tenant: %v", err)
		}
		profile, err := sessions.resolve(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		if target, err := profile.ReadTarget(t.Context(), anotherTenant); target != nil || !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("foreign scope reached the active target reader: %v", err)
		}
		if err := profile.ConfirmWriter(t.Context(), anotherTenant); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("foreign scope reached the active registry: %v", err)
		}
		if observation, err := profile.ReadProvider(t.Context()); err != nil || !observation.ValidUntil.Equal(deadline) {
			t.Fatalf("observation did not honor the lease: %+v, %v", observation, err)
		}
		<-ctx.Done()
		if _, err := sessions.resolve(t.Context(), scope); !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("resolved an expired writer: %v", err)
		}
		if observation, err := profile.ReadProvider(t.Context()); observation != (dborderbridge.NativeDatabaseProviderObservation{}) || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("expired writer returned an observation: %+v, %v", observation, err)
		}
	})
}

func TestActiveWriterRuntimeDrainsBeforeReplacingAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := newNativeProviderSourceFixture(t)
	scope := f.session.Scope
	config := databaseOrderRuntimeFixture()
	config.Owner.CNPG.Writer.Namespace.Scope = scope
	config.Owner.CNPG.Admission.Namespace.Scope = scope
	installed := databaseOrderMountedAdmission(t, config)
	admission := databaseOrderRuntimeAdmission(t, config, installed)
	sessions, err := newActiveDatabaseWriterSessions(scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.resolve(ctx, scope); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("writer was visible before activation: %v", err)
	}
	if err := runDatabaseOrderOwnerWorkersWithWriter(ctx, installed, http.NotFoundHandler(), func(context.Context) (func(), error) {
		t.Error("registered a writer without active admission")
		return nil, dborderowner.ErrInvalid
	}); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("invalid admission reached registration: %v", err)
	}

	started, canceled := make(chan struct{}, 3), make(chan struct{}, 3)
	unblock := make(chan struct{})
	finish := sync.OnceFunc(func() { close(unblock) })
	defer finish()
	block := func(ctx context.Context) {
		started <- struct{}{}
		<-ctx.Done()
		canceled <- struct{}{}
		<-unblock
	}
	first := f.session
	first.ReadTarget = func(ctx context.Context, _ dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		block(ctx)
		return f.target, nil
	}
	first.ReadProvider = func(ctx context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
		block(ctx)
		return f.observation, nil
	}
	first.ConfirmWriter = func(ctx context.Context, _ dborderowner.Scope) error {
		block(ctx)
		return nil
	}
	ready, stopWorker := make(chan struct{}), make(chan struct{})
	failed := errors.New("worker failed")
	done := make(chan error, 1)
	var withdrawFirst func()
	go func() {
		done <- runDatabaseOrderOwnerWorkersWithWriter(ctx, installed, admission, func(running context.Context) (func(), error) {
			if release, err := installed.Activate(admission); !errors.Is(err, dborderowner.ErrConflict) {
				if release != nil {
					release()
				}
				t.Error("writer registration preceded admission activation")
			}
			withdraw, err := sessions.register(running, first)
			withdrawFirst = withdraw
			return withdraw, err
		}, func(ctx context.Context) error {
			close(ready)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-stopWorker:
				return failed
			}
		})
	}()
	waitDatabaseOrderRuntime(t, ctx, ready)
	profile, err := sessions.resolve(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 3)
	go func() {
		target, err := profile.ReadTarget(ctx, scope)
		if target != nil {
			t.Error("withdrawn target callback returned a result")
		}
		results <- err
	}()
	go func() {
		observation, err := profile.ReadProvider(ctx)
		if observation != (dborderbridge.NativeDatabaseProviderObservation{}) {
			t.Error("withdrawn provider callback returned a result")
		}
		results <- err
	}()
	go func() { results <- profile.ConfirmWriter(ctx, scope) }()
	for range 3 {
		waitDatabaseOrderRuntime(t, ctx, started)
	}
	close(stopWorker)
	for range 3 {
		waitDatabaseOrderRuntime(t, ctx, canceled)
	}
	if _, err := sessions.resolve(ctx, scope); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("withdrawing writer was still available: %v", err)
	}
	if _, err := sessions.register(ctx, f.session); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("writer slot reopened before draining: %v", err)
	}
	if release, err := installed.Activate(admission); !errors.Is(err, dborderowner.ErrConflict) {
		if release != nil {
			release()
		}
		t.Fatalf("admission reopened before draining: %v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("runtime returned with active writer reads: %v", err)
	default:
	}
	finish()
	for range 3 {
		if err := <-results; !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("stale callback result was accepted: %v", err)
		}
	}
	if err := <-done; !errors.Is(err, failed) {
		t.Fatalf("runtime lost the worker error: %v", err)
	}
	if _, err := sessions.resolve(ctx, scope); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("writer was visible after withdrawal: %v", err)
	}
	release, err := installed.Activate(admission)
	if err != nil {
		t.Fatalf("next admission blocked after drain: %v", err)
	}
	defer release()
	withdraw, err := sessions.register(ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	defer withdraw()
	withdrawFirst()
	if err := profile.ConfirmWriter(ctx, scope); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("old capability reached the replacement writer: %v", err)
	}
	current, err := sessions.resolve(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := current.ConfirmWriter(ctx, scope); err != nil || f.walCalls != 1 {
		t.Fatalf("replacement writer did not own the slot: %v, WAL calls %d", err, f.walCalls)
	}
}
