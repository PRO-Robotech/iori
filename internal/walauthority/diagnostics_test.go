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
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestWALRejectionOnlyRecordsVerificationStage(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	const marker = "do-not-log-topology-or-underlying-error"
	var out bytes.Buffer
	useWALDiagnosticLog(t, &out)
	for _, stage := range []string{"admission_open", "generation_or_channel", "primary_address", "stream_observation", "standby_catchup", "admission_close", "success"} {
		t.Run(stage, func(t *testing.T) {
			out.Reset()
			reads := 0
			reader := admissionReaderFunc(func(context.Context, string) (Admission, error) {
				reads++
				if stage == "admission_open" || stage == "admission_close" && reads == 2 {
					return Admission{}, errors.New(marker)
				}
				return testAdmission(), nil
			})
			observer := streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
				if stage == "stream_observation" {
					return nil, errors.New(marker)
				}
				sample := testStreamObservation(a)
				if stage == "standby_catchup" {
					sample.FlushLSN = "A/10"
				}
				return []StreamObservation{sample}, nil
			})
			handler := mustTestOwner(t, testOwnerConfig(), reader, observer)
			packet := testOwnerPacket(confirmPhase)
			if stage == "generation_or_channel" {
				packet.Generation = "24"
			}
			if stage == "primary_address" {
				packet.Primary.ServerAddress = "192.0.2.44"
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
			if stage == "success" {
				if response.Code != http.StatusOK || out.Len() != 0 {
					t.Fatalf("unexpected successful verification %d log bytes=%d", response.Code, out.Len())
				}
				return
			}
			if response.Code != http.StatusServiceUnavailable || response.Body.String() != "WAL authority unavailable\n" {
				t.Fatalf("public rejection changed, code=%d", response.Code)
			}
			var event map[string]any
			if json.Unmarshal(out.Bytes(), &event) != nil || event["phase"] != confirmPhase || event["stage"] != stage ||
				event["elapsed_ms"] == nil || event["expired"] != false || event["verification_context"] != "active" ||
				event["wal_request_ref"] != walRequestReference(packet.RequestID) {
				t.Fatalf("missing diagnostic for %s: %v", stage, event)
			}
			for k := range event {
				switch k {
				case "time", "level", "msg", "phase", "stage", "elapsed_ms", "expired", "verification_context", "wal_request_ref":
				default:
					t.Errorf("unexpected field %s", k)
				}
			}
			for _, forbidden := range []string{marker, packet.Primary.ServerAddress, packet.InstallationID, packet.RequestID, packet.InsertLSN, packet.StandbyChannel} {
				if strings.Contains(out.String(), forbidden) {
					t.Fatal("operator diagnostic exposed request data")
				}
			}
		})
	}
}

func TestWALVerificationActivityCountsOnlyAuthenticatedKindAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := captureWALDiagnostics(t)
		ca := newAuthorityTestCA(t)
		const pinnedURI = "spiffe://infra.example/diagnostic-pin"
		pinned := ca.issue(t, x509.ExtKeyUsageClientAuth, "", pinnedURI)
		caller := testPinnedWALCaller(t, pinnedURI, pinned)
		caller.Role = "projectionReconciler"
		clientState := func(cert tls.Certificate) *tls.ConnectionState {
			t.Helper()
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
				VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
		}
		activity := new(OwnerActivity)
		cfg := testOwnerConfig()
		cfg.Profile, cfg.Activity = ProfileKindSingleNode, activity
		cfg.AllowedCallers = []OwnerCaller{caller}
		admission := testAdmission()
		admission.Profile, admission.Standby.Remote = ProfileKindSingleNode, false
		admission.Standby.Channel = "_cnpg_iori_postgres_2"
		handler := mustTestOwner(t, cfg, admissionReaderFunc(func(context.Context, string) (Admission, error) {
			return admission, nil
		}), streamObserverFunc(stableTestStream))

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := activity.StartLogging(ctx)
		defer stop()
		synctest.Wait()

		send := func(state *tls.ConnectionState, packet wireRequest, want int) {
			t.Helper()
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
			if response.Code != want {
				t.Fatalf("WAL %s status = %d, want %d", packet.Phase, response.Code, want)
			}
		}
		primary := testOwnerTLS(t, ca)
		open, confirm := testOwnerPacket(openPhase), testOwnerPacket(confirmPhase)
		confirm.StandbyChannel = admission.Standby.Channel
		send(primary, open, http.StatusOK)
		send(primary, open, http.StatusOK)
		send(clientState(pinned), confirm, http.StatusOK)
		send(clientState(ca.issue(t, x509.ExtKeyUsageClientAuth, "", pinnedURI)), open, http.StatusForbidden)
		wrongInstallation := open
		wrongInstallation.InstallationID = "other-installation"
		send(primary, wrongInstallation, http.StatusForbidden)
		refused := confirm
		refused.Generation = "24"
		send(clientState(pinned), refused, http.StatusServiceUnavailable)
		if event, _ := nextWALDiagnostic(t, events); event["stage"] != "generation_or_channel" {
			t.Fatalf("unexpected verification failure event %v", event)
		}
		assertNoWALActivity(t, events)

		time.Sleep(30 * time.Second)
		synctest.Wait()
		want := map[string]struct{ Open, Confirm uint64 }{
			"primary":              {Open: 2},
			"projectionReconciler": {Confirm: 2},
		}
		checkActivity := func(want map[string]struct{ Open, Confirm uint64 }) {
			t.Helper()
			select {
			case raw := <-events:
				var got struct {
					Message  string                                    `json:"msg"`
					WindowMS int64                                     `json:"window_ms"`
					ByRole   map[string]struct{ Open, Confirm uint64 } `json:"by_role"`
				}
				if err := json.Unmarshal([]byte(raw), &got); err != nil || got.Message != "WAL verification activity" ||
					got.WindowMS != 30000 || !maps.Equal(got.ByRole, want) {
					t.Fatalf("activity = %s, want counts %v", raw, want)
				}
				for _, private := range []string{pinnedURI, testOwnerCaller, open.InstallationID, confirm.RequestID,
					confirm.Primary.ServerAddress, confirm.StandbyChannel, confirm.InsertLSN} {
					if strings.Contains(raw, private) {
						t.Fatal("activity log contains request or peer data")
					}
				}
			default:
				t.Fatal("missing activity for a nonempty window")
			}
		}
		checkActivity(want)

		time.Sleep(30 * time.Second)
		synctest.Wait()
		assertNoWALActivity(t, events)

		send(primary, confirm, http.StatusOK)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		checkActivity(map[string]struct{ Open, Confirm uint64 }{"primary": {Confirm: 1}})

		cancel()
		stop()
		send(primary, confirm, http.StatusOK)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		assertNoWALActivity(t, events)
	})
}

func TestWALVerificationActivityIsDisabledForProduction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := captureWALDiagnostics(t)
		activity := new(OwnerActivity)
		cfg := testOwnerConfig()
		cfg.Profile, cfg.Activity = ProfileProduction, activity
		handler := mustTestOwner(t, cfg, admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream))
		stop := activity.StartLogging(t.Context())
		defer stop()
		synctest.Wait()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, testOwnerRequest(t.Context(), testOwnerTLS(t, newAuthorityTestCA(t)),
			testOwnerBody(t, testOwnerPacket(openPhase))))
		if response.Code != http.StatusOK {
			t.Fatalf("production WAL status = %d", response.Code)
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		assertNoWALActivity(t, events)
	})
}

func assertNoWALActivity(t *testing.T, events walDiagnosticEvents) {
	t.Helper()
	select {
	case event := <-events:
		t.Fatalf("unexpected WAL diagnostic %s", event)
	default:
	}
}

func TestWALDiagnosticsCorrelateOwnerDeadlineAnd503(t *testing.T) {
	const privateMarker = "private-admission-reader-detail"
	events := captureWALDiagnostics(t)
	config := testOwnerConfig()
	config.Timeout = 50 * time.Millisecond
	owner := mustTestOwner(t, config, admissionReaderFunc(func(ctx context.Context, _ string) (Admission, error) {
		<-ctx.Done()
		return Admission{}, errors.New(privateMarker)
	}), streamObserverFunc(stableTestStream))
	wireIDs := make(chan string, 1)
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		packet, valid := decodeWALRequest(raw)
		if !valid {
			t.Error("client generated invalid WAL request")
			return
		}
		wireIDs <- packet.RequestID
		r.Body = io.NopCloser(bytes.NewReader(raw))
		owner.ServeHTTP(w, r)
	})

	requestID := uuid.NewString()
	ctx := access.WithTraceID(t.Context(), requestID)
	if _, err := client.Open(ctx, testPrimary()); !errors.Is(err, errUnavailable) {
		t.Fatalf("Open = %v", err)
	}
	wireID := waitWALDiagnostic(t, wireIDs)
	ownerEvent, ownerRaw := nextWALDiagnostic(t, events)
	clientEvent, clientRaw := nextWALDiagnostic(t, events)
	if ownerEvent["msg"] != "WAL verification unavailable" || ownerEvent["phase"] != openPhase ||
		ownerEvent["stage"] != "admission_open" || ownerEvent["verification_context"] != "deadline_exceeded" || ownerEvent["expired"] != true {
		t.Fatalf("owner diagnostic = %v", ownerEvent)
	}
	if clientEvent["msg"] != "WAL client verification unavailable" || clientEvent["phase"] != openPhase ||
		clientEvent["stage"] != "owner_http_status" || clientEvent["http_status"] != float64(http.StatusServiceUnavailable) ||
		clientEvent["request_id"] != requestID || clientEvent["call_context"] != "active" || clientEvent["parent_context"] != "active" {
		t.Fatalf("client diagnostic = %v", clientEvent)
	}
	if budget, ok := clientEvent["budget_ms"].(float64); !ok || budget <= 0 || budget > float64(defaultTimeout.Milliseconds()) {
		t.Fatalf("client exchange had an unexpected deadline budget: %v", clientEvent)
	}
	if ownerEvent["wal_request_ref"] != walRequestReference(wireID) ||
		clientEvent["wal_request_ref"] != ownerEvent["wal_request_ref"] {
		t.Fatal("client and owner diagnostics disagree on the WAL reference")
	}
	for _, forbidden := range []string{wireID, privateMarker, testInstallation, testChannel, testPrimary().ServerAddress, testPrimary().SystemIdentifier} {
		if strings.Contains(ownerRaw, forbidden) || strings.Contains(clientRaw, forbidden) {
			t.Fatal("diagnostic exposed incoming or upstream data")
		}
	}
}

func TestWALDiagnosticsCorrelateCanceledConfirm(t *testing.T) {
	for _, stage := range []string{"request_written", "response_started"} {
		t.Run(stage, func(t *testing.T) {
			testWALCanceledConfirm(t, stage)
		})
	}
}

func testWALCanceledConfirm(t *testing.T, stage string) {
	events := captureWALDiagnostics(t)
	arrived, written := make(chan struct{}), make(chan struct{})
	firstByte, release := make(chan struct{}), make(chan struct{})
	allowReply := sync.OnceFunc(func() { close(release) })
	defer allowReply()
	owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(func(ctx context.Context, _ string) (Admission, error) {
		close(arrived)
		<-ctx.Done()
		// The final 503 must not race the client's snapshot of its last HTTP event.
		<-release
		return Admission{}, ctx.Err()
	}), streamObserverFunc(stableTestStream))
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if stage == "response_started" {
			// Give the transport a real first byte without a final status.
			w.WriteHeader(http.StatusEarlyHints)
		}
		owner.ServeHTTP(w, r)
	})
	ctx, cancel := context.WithCancel(access.WithTraceID(t.Context(), "private-untrusted-context-value"))
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotFirstResponseByte: func() { close(firstByte) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				close(written)
			}
		},
	})
	primary := testPrimary()
	result := make(chan error, 1)
	go func() {
		result <- client.Confirm(ctx, store.WALApproval{Generation: 23, Primary: primary, Standby: testChannel},
			store.WALBoundary{Primary: primary, InsertLSN: "A/FFFFFFF0"})
	}()
	waitWALDiagnostic(t, arrived)
	waitWALDiagnostic(t, written)
	if stage == "response_started" {
		waitWALDiagnostic(t, firstByte)
	}
	cancel()
	if err := waitWALDiagnostic(t, result); !errors.Is(err, errUnavailable) {
		t.Fatalf("Confirm = %v", err)
	}
	allowReply()

	first, firstRaw := nextWALDiagnostic(t, events)
	second, secondRaw := nextWALDiagnostic(t, events)
	if first["msg"] == "WAL client verification unavailable" {
		first, second = second, first
	}
	if first["msg"] != "WAL verification unavailable" || first["phase"] != confirmPhase ||
		first["stage"] != "admission_open" || first["verification_context"] != "canceled" || first["expired"] != true {
		t.Fatalf("owner diagnostic = %v", first)
	}
	if second["msg"] != "WAL client verification unavailable" || second["phase"] != confirmPhase ||
		second["stage"] != stage || second["parent_context"] != "canceled" || second["call_context"] != "canceled" ||
		second["request_id"] != nil || second["http_status"] != nil ||
		first["wal_request_ref"] == nil || second["wal_request_ref"] != first["wal_request_ref"] {
		t.Fatalf("client diagnostic = %v", second)
	}
	if strings.Contains(firstRaw+secondRaw, "private-untrusted-context-value") {
		t.Fatal("diagnostic exposed an untrusted context value")
	}
}

func TestWALDiagnosticsRecordDNSOutcomeAndTiming(t *testing.T) {
	const (
		dnsHost  = "private-dns-host.example"
		dnsError = "private-dns-error-detail"
	)
	address := net.IPAddr{IP: net.IPv4(192, 0, 2, 44)}
	for _, tc := range []struct {
		state string
		stage string
		done  bool
		err   error
	}{
		{state: "pending", stage: "dns_started"},
		{state: "failed", stage: "dns_failed", done: true, err: errors.New(dnsError)},
		{state: "succeeded", stage: "dns_succeeded", done: true},
	} {
		t.Run(tc.state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var trace walHTTPTrace
				started := time.Now()
				ctx := trace.withContext(t.Context())
				hooks := httptrace.ContextClientTrace(ctx)
				hooks.GetConn(dnsHost)
				time.Sleep(4 * time.Millisecond)
				hooks.DNSStart(httptrace.DNSStartInfo{Host: dnsHost})
				time.Sleep(7 * time.Millisecond)
				if tc.done {
					hooks.DNSDone(httptrace.DNSDoneInfo{Addrs: []net.IPAddr{address}, Err: tc.err})
				}
				time.Sleep(8 * time.Millisecond)
				stage, attrs := trace.failureDetails("http_exchange", 0, errUnavailable, started)
				// A late callback cannot change the snapshot used for logging.
				hooks.DNSDone(httptrace.DNSDoneInfo{Err: errors.New(dnsError)})
				packet := testOwnerPacket(confirmPhase)
				var out bytes.Buffer
				logger := slog.New(slog.NewJSONHandler(&out, nil))
				logWALClientFailure(logger, t.Context(), ctx, packet, stage, 0, started, attrs)
				var event map[string]any
				if err := json.Unmarshal(out.Bytes(), &event); err != nil {
					t.Fatal(err)
				}
				if event["stage"] != tc.stage || event["dns_state"] != tc.state || event["dns_started_after_ms"] != float64(4) {
					t.Fatalf("unexpected DNS stage or start: %v", event)
				}
				wantDuration, wantPending := any(float64(7)), any(nil)
				if !tc.done {
					wantDuration, wantPending = nil, float64(15)
				}
				if event["dns_duration_ms"] != wantDuration || event["dns_pending_ms"] != wantPending {
					t.Fatalf("unexpected DNS duration: %v", event)
				}
				for _, secret := range []string{dnsHost, dnsError, address.String(), packet.RequestID,
					packet.InstallationID, packet.Primary.ServerAddress, packet.InsertLSN, packet.StandbyChannel} {
					if strings.Contains(out.String(), secret) {
						t.Fatal("diagnostic exposed DNS or request data")
					}
				}
			})
		})
	}
}

func TestWALHTTPTraceKeepsFurthestStageDuringConcurrentCallbacks(t *testing.T) {
	var trace walHTTPTrace
	started := time.Now()
	hooks := httptrace.ContextClientTrace(trace.withContext(t.Context()))
	hooks.DNSStart(httptrace.DNSStartInfo{})
	hooks.ConnectStart("tcp", "")
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			hooks.GetConn("")
			hooks.DNSStart(httptrace.DNSStartInfo{})
			hooks.DNSDone(httptrace.DNSDoneInfo{})
		})
		wg.Go(func() {
			stage, _ := trace.failureDetails("http_exchange", 0, errUnavailable, started)
			if stage != "tcp_connect_started" {
				t.Errorf("late DNS or connection callback changed stage to %q", stage)
			}
		})
	}
	wg.Wait()
	for _, tc := range []struct {
		status int
		err    error
		stage  string
	}{
		{http.StatusServiceUnavailable, errUnavailable, "owner_http_status"},
		{http.StatusOK, errInvalidResponse, "response_envelope"},
	} {
		stage, attrs := trace.failureDetails("http_exchange", tc.status, tc.err, started)
		if stage != tc.stage || !slices.ContainsFunc(attrs, func(attr slog.Attr) bool {
			return attr.Key == "dns_state" && attr.Value.String() == "succeeded"
		}) {
			t.Errorf("got stage %q and DNS attributes %v, want %q with completed DNS", stage, attrs, tc.stage)
		}
	}
}

func TestWALDiagnosticsRecordDeadlineWhileWaitingForConnection(t *testing.T) {
	const (
		ordinaryLimit = 8
		queuedBudget  = 80 * time.Millisecond
	)
	events := captureWALDiagnostics(t)
	arrived, release := make(chan struct{}, ordinaryLimit+1), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		select {
		case <-release:
		default:
			arrived <- struct{}{}
			<-release
		}
		writeReply(t, w, testReply(packet))
	})
	results := make(chan error, ordinaryLimit)
	for range ordinaryLimit {
		go func() {
			_, err := client.Open(t.Context(), testPrimary())
			results <- err
		}()
	}
	for range ordinaryLimit {
		waitWALDiagnostic(t, arrived)
	}

	ctx, cancel := context.WithTimeout(t.Context(), queuedBudget)
	defer cancel()
	if _, err := client.Open(ctx, testPrimary()); !errors.Is(err, errUnavailable) {
		t.Fatalf("queued Open = %v", err)
	}
	select {
	case <-arrived:
		t.Fatal("request reached owner while all eight connections were occupied")
	default:
	}
	event, _ := nextWALDiagnostic(t, events)
	if event["stage"] != "connection_requested" || event["parent_context"] != "deadline_exceeded" ||
		event["call_context"] != "deadline_exceeded" || event["parent_budget_ms"] != event["budget_ms"] ||
		event["http_status"] != nil || event["wal_request_ref"] == nil || event["dns_state"] != nil ||
		event["dns_started_after_ms"] != nil || event["dns_duration_ms"] != nil || event["dns_pending_ms"] != nil {
		t.Fatalf("queued diagnostic = %v", event)
	}
	budget, ok := event["budget_ms"].(float64)
	if !ok || budget <= 0 || budget > float64(queuedBudget.Milliseconds()) {
		t.Fatalf("queued exchange had an unexpected deadline budget: %v", event)
	}

	finish()
	for range ordinaryLimit {
		if err := waitWALDiagnostic(t, results); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Open(t.Context(), testPrimary()); err != nil {
		t.Fatalf("released connection capacity did not admit another Open: %v", err)
	}
	select {
	case event := <-events:
		t.Fatalf("successful verification emitted %s", event)
	default:
	}
}

type walDiagnosticEvents chan string

func (events walDiagnosticEvents) Write(raw []byte) (int, error) {
	events <- string(raw)
	return len(raw), nil
}

func captureWALDiagnostics(t *testing.T) walDiagnosticEvents {
	t.Helper()
	events := make(walDiagnosticEvents, 32)
	useWALDiagnosticLog(t, events)
	return events
}

func useWALDiagnosticLog(t *testing.T, output io.Writer) {
	t.Helper()
	old := slog.Default()
	writer, flags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	slog.SetDefault(slog.New(slog.NewJSONHandler(output, nil)))
}

func waitWALDiagnostic[T any](t *testing.T, value <-chan T) T {
	t.Helper()
	select {
	case got := <-value:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the diagnostic fixture")
		var zero T
		return zero
	}
}

func nextWALDiagnostic(t *testing.T, events walDiagnosticEvents) (map[string]any, string) {
	t.Helper()
	raw := waitWALDiagnostic(t, events)
	var event map[string]any
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		t.Fatal(err)
	}
	return event, raw
}
