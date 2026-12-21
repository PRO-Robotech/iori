// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestKindWALObservationPreservesLiveVerification(t *testing.T) {
	admission := kindAddressRefreshTestAdmission()
	setting := admission.Primary.SynchronousStandbyNames
	admission.Primary.SynchronousStandbyNames = strings.Repeat("\v", maxStandbySettingBytes-len(setting)) + setting
	var current atomic.Pointer[Admission]
	current.Store(&admission)
	type requestMarker struct{}
	var revoke, loseStream bool
	var reads, samples, exchanges int
	controller := testKindObservationController(t,
		admissionReaderFunc(func(ctx context.Context, _ string) (Admission, error) {
			if ctx.Value(requestMarker{}) != nil {
				reads++
			}
			return *current.Load(), nil
		}),
		streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
			if ctx.Value(requestMarker{}) != nil {
				samples++
				if loseStream {
					return nil, errors.New("evidence unavailable")
				}
				if revoke {
					closed := a
					closed.Revision++
					closed.Active = false
					current.Store(&closed)
				}
			}
			return stableTestStream(ctx, a)
		}),
	)
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	handler := testKindPublicationAPI(t, config, func(ctx context.Context, payload []byte) ([]byte, error) {
		exchanges++
		result, err := controller(ctx, payload)
		if err != nil || len(payload) > maxWALObservationBytes || len(result) > maxWALObservationBytes {
			t.Fatalf("expected one bounded observation exchange, request=%d reply=%d err=%v", len(payload), len(result), err)
		}
		return result, err
	})
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	ctx := context.WithValue(t.Context(), requestMarker{}, true)
	check := func(packet wireRequest, status int) []byte {
		t.Helper()
		before := exchanges
		result := callKindPublication(t, ctx, handler, state, packet)
		if result.Code != status || exchanges != before+1 {
			t.Fatalf("phase %s returned %d, want %d and one exchange, got %d exchanges", packet.Phase, result.Code, status, exchanges-before)
		}
		return result.Body.Bytes()
	}
	open := testOwnerPacket(openPhase)
	open.Primary = wirePrimary(admission.Primary)
	body := check(open, http.StatusOK)
	reply, err := decodeResponse(body, openPhase, config.Profile)
	if err != nil || reply.Approval != admission.approval() || len(body) <= maxWALObservationBytes {
		t.Fatalf("public response did not preserve the complete admitted primary: %v", err)
	}
	confirm := testOwnerPacket(confirmPhase)
	confirm.Primary, confirm.StandbyChannel = open.Primary, admission.Standby.Channel
	body = check(confirm, http.StatusOK)
	reply, err = decodeResponse(body, confirmPhase, config.Profile)
	if err != nil || !reply.Flush.proves(reply.Approval, parseLSN(confirm.InsertLSN)) || reads != 4 || samples != 2 {
		t.Fatalf("open and confirm must independently read and resample, got %d admission reads, %d SQL samples, error %v", reads, samples, err)
	}

	probe := testReadinessPacket(admission, "B/10", 0)
	until := time.Now().Add(2 * time.Second)
	for {
		publication, err := decodeReadinessResponse(check(probe, http.StatusOK), probe, config.Profile)
		if err != nil || !time.Now().Before(until) {
			t.Fatalf("controller readiness did not publish: %q, %v", publication.Status, err)
		}
		if publication.Status == readinessReady {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if reads != 4 || samples != 2 {
		t.Fatalf("reading readiness performed another live observation: %d reads and %d samples", reads, samples)
	}

	loseStream = true
	check(confirm, http.StatusServiceUnavailable)
	loseStream, revoke = false, true
	check(confirm, http.StatusServiceUnavailable)
	revoke = false
	publication, err := decodeReadinessResponse(check(probe, http.StatusOK), probe, config.Profile)
	if err != nil || publication.Status != primaryUnavailable {
		t.Fatalf("revoked admission left a readiness publication: %q, %v", publication.Status, err)
	}
	check(open, http.StatusServiceUnavailable)
	current.Store(&admission)
	check(open, http.StatusServiceUnavailable)
	newAdmission := admission
	newAdmission.Revision += 2
	newAdmission.Generation++
	current.Store(&newAdmission)
	check(confirm, http.StatusServiceUnavailable)
	confirm.Generation = strconv.FormatUint(newAdmission.Generation, 10)
	check(confirm, http.StatusOK)
}

func TestKindWALObservationRejectsReplayAndSubstitution(t *testing.T) {
	admission := kindAddressRefreshTestAdmission()
	worker := testKindObservationController(t, admissionReaderFunc(func(context.Context, string) (Admission, error) {
		return admission, nil
	}), streamObserverFunc(stableTestStream))
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerPacket(confirmPhase)
	packet.StandbyChannel = admission.Standby.Channel
	var replay []byte
	capture := testKindPublicationAPI(t, config, func(ctx context.Context, request []byte) ([]byte, error) {
		var err error
		replay, err = worker(ctx, request)
		return replay, err
	})
	if result := callKindPublication(t, t.Context(), capture, state, packet); result.Code != http.StatusOK {
		t.Fatalf("recording a genuine result returned %d: %s", result.Code, result.Body)
	}
	for _, trial := range []struct {
		name     string
		callback func(context.Context, []byte) ([]byte, error)
	}{
		{"replayed result with same public nonce and request", func(context.Context, []byte) ([]byte, error) { return replay, nil }},
		{"substituted insert LSN", func(ctx context.Context, raw []byte) ([]byte, error) {
			return worker(ctx, bytes.Replace(raw, []byte("A/FFFFFFF0"), []byte("B/1"), 1))
		}},
		{"substituted expiry", func(ctx context.Context, raw []byte) ([]byte, error) {
			var request kindObservationIntent
			if err := json.Unmarshal(raw, &request); err != nil {
				return nil, err
			}
			request.ExpiresAt -= int64(time.Millisecond)
			changed, err := json.Marshal(request)
			if err != nil {
				return nil, err
			}
			return worker(ctx, changed)
		}},
		{"extra response field", func(ctx context.Context, raw []byte) ([]byte, error) {
			result, err := worker(ctx, raw)
			return append([]byte(`{"extra":true,`), bytes.TrimPrefix(result, []byte{'{'})...), err
		}},
		{"different response generation", func(ctx context.Context, raw []byte) ([]byte, error) {
			result, err := worker(ctx, raw)
			return bytes.Replace(result, []byte(`"generation":"23"`), []byte(`"generation":"24"`), 1), err
		}},
		{"oversized reply", func(context.Context, []byte) ([]byte, error) {
			return append(bytes.Clone(replay), bytes.Repeat([]byte{' '}, maxWALObservationBytes)...), nil
		}},
		{"transport unavailable", func(context.Context, []byte) ([]byte, error) { return nil, errors.New("transport error") }},
	} {
		t.Run(trial.name, func(t *testing.T) {
			handler := testKindPublicationAPI(t, config, trial.callback)
			if result := callKindPublication(t, t.Context(), handler, state, packet); result.Code != http.StatusServiceUnavailable {
				t.Fatalf("invalid observation returned %d: %s", result.Code, result.Body)
			}
		})
	}
	t.Run("late genuine reply", func(t *testing.T) {
		config := config
		config.Timeout = 250 * time.Millisecond
		handler := testKindPublicationAPI(t, config, func(ctx context.Context, raw []byte) ([]byte, error) {
			result, err := worker(ctx, raw)
			if err != nil {
				t.Fatalf("controller could not return a genuine reply before the deadline: %v", err)
			}
			<-ctx.Done()
			return result, nil
		})
		if result := callKindPublication(t, t.Context(), handler, state, packet); result.Code != http.StatusServiceUnavailable {
			t.Fatalf("late observation returned %d: %s", result.Code, result.Body)
		}
	})
	t.Run("expired intent", func(t *testing.T) {
		handler := testKindPublicationAPI(t, config, func(ctx context.Context, raw []byte) ([]byte, error) {
			var request kindObservationIntent
			if err := json.Unmarshal(raw, &request); err != nil {
				t.Fatal(err)
			}
			request.ExpiresAt = time.Now().Add(-time.Second).UnixNano()
			expired, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			result, err := worker(ctx, expired)
			if len(result) != 0 || !errors.Is(err, errUnavailable) {
				t.Fatalf("controller answered an expired intent: %s, %v", result, err)
			}
			return result, err
		})
		if result := callKindPublication(t, t.Context(), handler, state, packet); result.Code != http.StatusServiceUnavailable {
			t.Fatalf("expired intent returned %d: %s", result.Code, result.Body)
		}
	})
}

func TestKindWALPublicationCannotFinalizeAfterShutdown(t *testing.T) {
	worker := testKindObservationController(t, admissionReaderFunc(func(context.Context, string) (Admission, error) {
		return kindAddressRefreshTestAdmission(), nil
	}), streamObserverFunc(stableTestStream))
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	live, cancel := context.WithCancel(t.Context())
	defer cancel()
	api, err := NewKindPublicationAPI(live, config, func(ctx context.Context, payload []byte) ([]byte, error) {
		answer, err := worker(ctx, payload)
		if err != nil || len(answer) == 0 {
			t.Fatalf("expected a valid reply before shutdown: %v", err)
		}
		cancel()
		return answer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	result := callKindPublication(t, t.Context(), api, testOwnerTLS(t, newAuthorityTestCA(t)), testOwnerPacket(openPhase))
	if result.Code != http.StatusServiceUnavailable || live.Err() == nil {
		t.Fatalf("published a result after shutdown: %d", result.Code)
	}
}

func TestKindWALPublicationEnforcesRolesAndRevalidatesCaller(t *testing.T) {
	admission := kindAddressRefreshTestAdmission()
	worker := testKindObservationController(t, admissionReaderFunc(func(context.Context, string) (Admission, error) {
		return admission, nil
	}), streamObserverFunc(stableTestStream))
	config := testOwnerConfig()
	config.Profile, config.Activity = ProfileKindSingleNode, &OwnerActivity{}
	ca := newAuthorityTestCA(t)
	primary := testOwnerTLS(t, ca)
	var exchanges int
	var expirePrimary bool
	addCaller := func(role, uri string) *tls.ConnectionState {
		t.Helper()
		certificate := ca.issue(t, x509.ExtKeyUsageClientAuth, "", uri)
		caller := testPinnedWALCaller(t, uri, certificate)
		caller.Role = role
		config.AllowedCallers = append(config.AllowedCallers, caller)
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
	}
	proxy := addCaller("proxy", "spiffe://infra.example/proxy")
	capture := addCaller(QualificationCaptureRole, QualificationCaptureURI)
	migration := addCaller(MigrationStageIssuerRole, MigrationStageIssuerURI)
	handler := testKindPublicationAPI(t, config, func(ctx context.Context, payload []byte) ([]byte, error) {
		exchanges++
		result, err := worker(ctx, payload)
		if expirePrimary {
			primary.PeerCertificates[0].NotAfter = time.Now().Add(-time.Second)
		}
		return result, err
	})
	open := testOwnerPacket(openPhase)
	probe := testReadinessPacket(admission, "B/10", 0)
	for _, trial := range []struct {
		peer   *tls.ConnectionState
		packet wireRequest
		status int
	}{
		{nil, open, http.StatusForbidden}, {capture, probe, http.StatusForbidden}, {migration, probe, http.StatusForbidden},
		{primary, probe, http.StatusOK}, {proxy, probe, http.StatusOK}, {capture, open, http.StatusOK}, {migration, open, http.StatusOK},
	} {
		if result := callKindPublication(t, t.Context(), handler, trial.peer, trial.packet); result.Code != trial.status {
			t.Fatalf("phase %s returned %d, want %d", trial.packet.Phase, result.Code, trial.status)
		}
	}
	if exchanges != 4 || len(config.Activity.counts) != 2 || config.Activity.counts[QualificationCaptureRole].open != 1 ||
		config.Activity.counts[MigrationStageIssuerRole].open != 1 {
		t.Fatalf("publication dispatched %d exchanges and counted %v", exchanges, config.Activity.counts)
	}
	expirePrimary = true
	if result := callKindPublication(t, t.Context(), handler, primary, open); result.Code != http.StatusForbidden || exchanges != 5 {
		t.Fatalf("caller expiry after observation returned %d with %d exchanges", result.Code, exchanges)
	}
}

func testKindObservationController(t *testing.T, reader AdmissionReader, observer StreamObserver) func(context.Context, []byte) ([]byte, error) {
	t.Helper()
	controller, release, err := NewKindObservationController(t.Context(), testInstallation, defaultTimeout,
		func(context.Context) (AdmissionReader, StreamObserver, func() error, error) {
			return reader, observer, func() error { return nil }, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	return controller
}

func testKindPublicationAPI(t *testing.T, config OwnerConfig, observe func(context.Context, []byte) ([]byte, error)) http.Handler {
	t.Helper()
	api, err := NewKindPublicationAPI(t.Context(), config, observe)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func callKindPublication(t *testing.T, ctx context.Context, handler http.Handler, state *tls.ConnectionState, packet wireRequest) *httptest.ResponseRecorder {
	t.Helper()
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, testOwnerRequest(ctx, state, testOwnerBody(t, packet)))
	return result
}
