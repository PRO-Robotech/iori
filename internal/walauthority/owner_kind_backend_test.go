// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLazyKindWALReadinessOpensBeforeRequestsAndStopsWithOwner(t *testing.T) {
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	started, ended := make(chan struct{}), make(chan struct{})
	var opens atomic.Int32
	handler, release, err := NewLazyKindOwner(t.Context(), config, func(ctx context.Context) (AdmissionReader, StreamObserver, func() error, error) {
		if opens.Add(1) == 1 {
			close(started)
			defer close(ended)
		}
		<-ctx.Done()
		return nil, nil, nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("Kind readiness controller waited for an incoming request")
	}
	packet := testReadinessPacket(kindAddressRefreshTestAdmission(), "B/10", 0)
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
	reply, err := decodeReadinessResponse(result.Body.Bytes(), packet, config.Profile)
	if result.Code != http.StatusOK || err != nil || reply.Status != primaryUnavailable || opens.Load() != 1 {
		t.Fatalf("readiness during enrollment: status=%d publication=%q opens=%d error=%v", result.Code, reply.Status, opens.Load(), err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	default:
		t.Fatal("Kind readiness controller was still opening the backend at release")
	}
}

func TestLazyKindOwnerVerifiesEveryAuthorizedOperation(t *testing.T) {
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	admission := kindAddressRefreshTestAdmission()
	var opens, reads, samples, releases int
	closeBackend := func() error { releases++; return nil }
	handler, release, err := newLazyKindOwner(t.Context(), config, func(ctx context.Context) (AdmissionReader, StreamObserver, func() error, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > defaultTimeout {
			t.Errorf("unexpected WAL open deadline %v", deadline)
		}
		opens++
		if opens == 1 {
			return nil, nil, closeBackend, errors.New("placement unpublished")
		}
		reader := admissionReaderFunc(func(context.Context, string) (Admission, error) { reads++; return admission, nil })
		observer := streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
			samples++
			return stableTestStream(ctx, a)
		})
		return reader, observer, closeBackend, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerPacket(openPhase)
	valid := testOwnerBody(t, packet)
	wrongInstallation := packet
	wrongInstallation.InstallationID = "other-iori"
	check := func(request *http.Request, status int) {
		t.Helper()
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, request)
		if reply.Code != status {
			t.Fatalf("WAL status %d, want %d: %s", reply.Code, status, reply.Body)
		}
	}
	check(testOwnerRequest(t.Context(), nil, valid), http.StatusForbidden)
	check(testOwnerRequest(t.Context(), state, `{}`), http.StatusBadRequest)
	check(testOwnerRequest(t.Context(), state, testOwnerBody(t, wrongInstallation)), http.StatusForbidden)
	if opens != 0 {
		t.Fatalf("owner opened %d times without an authorized operation", opens)
	}
	check(testOwnerRequest(t.Context(), state, valid), http.StatusServiceUnavailable)
	if reads != 0 || samples != 0 || releases != 1 {
		t.Fatalf("unpublished placement: reads=%d samples=%d releases=%d", reads, samples, releases)
	}
	check(testOwnerRequest(t.Context(), state, valid), http.StatusOK)
	confirm := testOwnerPacket(confirmPhase)
	confirm.StandbyChannel = admission.Standby.Channel
	check(testOwnerRequest(t.Context(), state, testOwnerBody(t, confirm)), http.StatusOK)
	if opens != 2 || reads != 4 || samples != 2 {
		t.Fatalf("WAL open and confirm: opens=%d reads=%d samples=%d", opens, reads, samples)
	}
	admission.Active = false
	admission.Revision++
	check(testOwnerRequest(t.Context(), state, valid), http.StatusServiceUnavailable)
	admission.Active = true
	admission.Revision++
	check(testOwnerRequest(t.Context(), state, valid), http.StatusServiceUnavailable)
	if reads != 6 || samples != 2 || opens != 2 {
		t.Fatalf("revoked WAL generation: opens=%d reads=%d samples=%d", opens, reads, samples)
	}
	if err := release(); err != nil || releases != 2 {
		t.Fatalf("WAL backend release: count=%d error=%v", releases, err)
	}
}

func TestLazyKindOwnerSharesInstallationAndCancelsWaiters(t *testing.T) {
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	config.Timeout = maxTimeout
	admission := kindAddressRefreshTestAdmission()
	started, publish := make(chan struct{}), make(chan struct{})
	var opens atomic.Int32
	handler, release, err := newLazyKindOwner(t.Context(), config, func(ctx context.Context) (AdmissionReader, StreamObserver, func() error, error) {
		if opens.Add(1) == 1 {
			close(started)
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		case <-publish:
		}
		reader := admissionReaderFunc(func(context.Context, string) (Admission, error) { return admission, nil })
		return reader, streamObserverFunc(stableTestStream), func() error { return nil }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	body := testOwnerBody(t, testOwnerPacket(openPhase))
	call := func(ctx context.Context) <-chan int {
		reply := make(chan int, 1)
		go func() {
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, testOwnerRequest(ctx, state, body))
			reply <- result.Code
		}()
		return reply
	}
	first := call(t.Context())
	select {
	case <-started:
	case code := <-first:
		t.Fatalf("first request returned %d before waiting for placement", code)
	}
	waiter, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if code := <-call(waiter); code != http.StatusServiceUnavailable {
		t.Fatalf("canceled WAL waiter returned %d", code)
	}
	next := call(t.Context())
	close(publish)
	for _, reply := range []<-chan int{first, next} {
		if code := <-reply; code != http.StatusOK {
			t.Fatalf("WAL verification returned %d after placement", code)
		}
	}
	if attempts := opens.Load(); attempts != 1 {
		t.Fatalf("concurrent requests opened %d WAL backends", attempts)
	}
}

func TestLazyKindOwnerReleaseCancelsOpenAndDiscardsLateBackend(t *testing.T) {
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	config.Timeout = maxTimeout
	started, canceled, reply := make(chan struct{}), make(chan error, 1), make(chan int, 1)
	var opened, closed atomic.Int32
	handler, release, err := newLazyKindOwner(t.Context(), config, func(ctx context.Context) (AdmissionReader, StreamObserver, func() error, error) {
		if opened.Add(1) == 1 {
			close(started)
		}
		<-ctx.Done()
		canceled <- ctx.Err()
		return admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream), func() error {
			closed.Add(1)
			return nil
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	body := testOwnerBody(t, testOwnerPacket(openPhase))
	go func() {
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, testOwnerRequest(t.Context(), state, body))
		reply <- result.Code
	}()
	select {
	case <-started:
	case code := <-reply:
		t.Fatalf("request returned %d before waiting for placement", code)
	}
	if err := release(); err != nil || closed.Load() != 1 {
		t.Fatalf("pending WAL backend was not released: count=%d error=%v", closed.Load(), err)
	}
	if code := <-reply; code != http.StatusServiceUnavailable {
		t.Fatalf("late WAL initialization returned %d", code)
	}
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, testOwnerRequest(t.Context(), state, body))
	if result.Code != http.StatusServiceUnavailable || opened.Load() != 1 {
		t.Fatalf("WAL owner reopened after release: status=%d opens=%d", result.Code, opened.Load())
	}
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("release ended WAL initialization with %v, want cancellation", err)
	}
}
