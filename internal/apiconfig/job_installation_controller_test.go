// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestJobInstallationObservationRequiresNewPassAfterCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var calls atomic.Int32
	first := make(chan struct{})
	resume := make(chan struct{})
	observations, stop := startJobInstallationController(ctx, func(context.Context) error { return nil },
		func(ctx context.Context, name string, uid kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			n := calls.Add(1)
			if n == 1 {
				close(first)
				select {
				case <-ctx.Done():
					return kubeobserve.JobAdmissionSnapshot{}, ctx.Err()
				case <-resume:
				}
			}
			if n == 3 {
				return kubeobserve.JobAdmissionSnapshot{}, jobledger.ErrDenied
			}
			return kubeobserve.JobAdmissionSnapshot{JobAdmissionActivation: kubeobserve.JobAdmissionActivation{
				Namespace: name, NamespaceUID: string(uid), ProfileDigest: fmt.Sprint(n)}}, nil
		}, nil)
	defer stop()
	scope := jobAdmissionNamespace("acc0123456789abcdefg", "10000000-0000-4000-8000-000000000001")
	subscribe := func() *jobObservation {
		t.Helper()
		s, err := observations.subscribe(scope)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := subscribe()
	select {
	case <-ctx.Done():
		t.Fatal("controller did not start")
	case <-first:
	}
	after, replica := subscribe(), subscribe()
	if after == before || replica != after {
		t.Fatal("subscriptions crossed the start of a pass")
	}
	if _, err := observations.admission(ctx, scope.subject.namespace, "other"); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatal("mixed namespace lifetimes")
	}
	close(resume)
	for i, r := range []*jobObservation{before, after} {
		select {
		case <-r.done:
			if r.err != nil || r.snapshot.NamespaceUID != string(scope.uid) || r.snapshot.ProfileDigest != fmt.Sprint(i+1) {
				t.Fatalf("pass %d: %+v", i, r)
			}
		case <-ctx.Done():
			t.Fatal("missing pass")
		}
	}
	if got, err := observations.admission(ctx, scope.subject.namespace, scope.uid); !errors.Is(err, jobledger.ErrDenied) || got != (kubeobserve.JobAdmissionSnapshot{}) || calls.Load() != 3 {
		t.Fatalf("reused an older admission after rejection: %+v %v", got, err)
	}
	if err := observations.version(ctx); err != nil || calls.Load() != 3 {
		t.Fatal("version-only observation read admission", err)
	}
	stop()
	if err := observations.version(ctx); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("stopped observer: %v", err)
	}
}

func TestJobInstallationNamespacesHaveIndependentDeadlines(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, jobObservedNamespaces)
	var healthy atomic.Bool
	o, stop := startJobInstallationController(ctx, func(context.Context) error { return nil },
		func(ctx context.Context, name string, uid kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			if name == "healthy" && healthy.CompareAndSwap(false, true) {
				return kubeobserve.JobAdmissionSnapshot{JobAdmissionActivation: kubeobserve.JobAdmissionActivation{Namespace: name}}, nil
			}
			started <- struct{}{}
			<-ctx.Done()
			return kubeobserve.JobAdmissionSnapshot{}, ctx.Err()
		}, nil)
	defer stop()
	for i := range jobObservedNamespaces - 1 {
		if _, err := o.subscribe(jobAdmissionNamespace(fmt.Sprint(i), "blocked")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("namespace blocked by unrelated work")
		case <-started:
		}
	}
	quick, cancelQuick := context.WithTimeout(ctx, time.Second)
	defer cancelQuick()
	got, err := o.admission(quick, "healthy", "uid")
	if err != nil || got.Namespace != "healthy" {
		t.Fatal("healthy observation stalled", err)
	}
	// A second subscription for that same Namespace fills the last slot
	// even if the controller has already closed its previous stream.
	if _, err := o.subscribe(jobAdmissionNamespace("healthy", "uid")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-quick.Done():
		t.Fatal("last worker did not run")
	}
	if _, err := o.subscribe(jobAdmissionNamespace("extra", "blocked")); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatal("unbounded stream count")
	}
	if err := o.version(quick); err != nil {
		t.Fatal("version behind a slow namespace", err)
	}
}

func TestJobInstallationControllerBoundsPendingAndStopsInFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{})
	o, stop := startJobInstallationController(ctx, func(context.Context) error { return nil },
		func(ctx context.Context, _ string, _ kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			close(entered)
			<-ctx.Done()
			return kubeobserve.JobAdmissionSnapshot{}, ctx.Err()
		}, nil)
	defer stop()
	result := make(chan error, 1)
	go func() {
		_, err := o.admission(ctx, "waiting", "uid")
		result <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("controller did not start")
	}
	for range jobSubscriptionsPerNamespace {
		if _, err := o.subscribe(jobAdmissionNamespace("waiting", "uid")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.admission(ctx, "waiting", "uid"); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("full queue: %v", err)
	}
	stop()
	if err := <-result; !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("in-flight cancellation: %v", err)
	}
}

func TestJobInstallationVersionIsPublishedIndependentlyOfRPCs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		o, stop := startJobInstallationController(t.Context(), func(ctx context.Context) error {
			switch calls.Add(1) {
			case 2:
				return jobledger.ErrDenied
			case 4:
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}, nil, nil)
		defer stop()
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("missing startup observation")
		}
		for range 100 {
			if err := o.version(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 1 {
			t.Fatal("plan requests initiated Kubernetes version checks")
		}
		time.Sleep(2100 * time.Millisecond)
		if err := o.version(t.Context()); !errors.Is(err, jobledger.ErrDenied) {
			t.Fatal("version drift did not revoke publication", err)
		}
		time.Sleep(2 * time.Second)
		if err := o.version(t.Context()); err != nil {
			t.Fatal("controller did not recover", err)
		}
		time.Sleep(3 * time.Second)
		if err := o.version(t.Context()); !errors.Is(err, jobledger.ErrUnavailable) {
			t.Fatal("retained expired version during slow check", err)
		}
	})
}

func TestJobInstallationCancelsPassWithoutSubscribers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	o, stop := startJobInstallationController(t.Context(), func(context.Context) error { return nil },
		func(pass context.Context, _ string, _ kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			close(started)
			<-pass.Done()
			close(stopped)
			return kubeobserve.JobAdmissionSnapshot{}, pass.Err()
		}, nil)
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := o.admission(ctx, "acc0123456789abcdefg", "10000000-0000-4000-8000-000000000004")
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("pass did not start")
	}
	cancel()
	if !errors.Is(<-done, jobledger.ErrUnavailable) {
		t.Fatal("cancelled read returned a result")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("orphan pass still running")
	}
}

func TestJobInstallationIdentityRejectsServiceAccountReplacement(t *testing.T) {
	q := kubeobserve.ProfileIdentityQuery{ClusterID: "iori-kind", AccountID: "account", ApplicationID: "app",
		NamespaceUID: "namespace", ServiceAccountUID: "first"}
	var calls atomic.Int32
	o, stop := startJobInstallationController(t.Context(), func(context.Context) error { return nil }, nil,
		func(context.Context, string, string) (kubeobserve.ProfileIdentityQuery, error) {
			value := q
			if calls.Add(1) > 1 {
				value.ServiceAccountUID = "replaced"
			}
			return value, nil
		})
	defer stop()
	installed, err := o.identity(t.Context(), q.AccountID, q.ApplicationID)
	if err != nil || installed != q {
		t.Fatalf("missing identity: %v", err)
	}
	if current, err := o.identity(t.Context(), q.AccountID, q.ApplicationID); err != nil || current.ServiceAccountUID == installed.ServiceAccountUID {
		t.Fatal("identity survived ServiceAccount replacement", err)
	}
	if _, err := o.identity(t.Context(), "another-account", q.ApplicationID); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatal("cross-account identity", err)
	}
}
