// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseOrderRuntimeBindsMountedAdmission(t *testing.T) {
	config := databaseOrderRuntimeFixture()
	installed := databaseOrderMountedAdmission(t, config)
	standalone := config
	standalone.Admission.ClientCAFile = "/unused"
	if server, err := databaseOrderAdmissionListener(&standalone, installed); !errors.Is(err, dborderowner.ErrInvalid) || server != nil {
		t.Fatalf("used a second admission listener: server=%v err=%v", server, err)
	}
	standalone = config
	if server, err := databaseOrderAdmissionListener(&standalone, nil); err == nil || server != nil {
		t.Fatal("started without either admission mode")
	}
	standalone = config
	standalone.Owner.CNPG.Admission.Namespace.Scope.Address.ProjectID = "foreign-project"
	if server, err := databaseOrderAdmissionListener(&standalone, installed); !errors.Is(err, dborderowner.ErrInvalid) || server != nil {
		t.Fatalf("mounted mismatched writer and admission: server=%v err=%v", server, err)
	}
	if server, err := databaseOrderAdmissionListener(&config, installed); err != nil || server != nil {
		t.Fatalf("mounted admission required a TCP listener: server=%v err=%v", server, err)
	}
	admission, err := dbordereffect.New(config.Owner.CNPG.Admission)
	if err != nil {
		t.Fatal(err)
	}
	release, err := installed.Activate(admission)
	if err != nil {
		t.Fatalf("bound handler was rejected by mounted admission: %v", err)
	}
	release()
}

func TestDatabaseOrderRuntimeRejectsInactiveWorker(t *testing.T) {
	config := databaseOrderRuntimeFixture()
	installed := databaseOrderMountedAdmission(t, config)
	work := func(context.Context) error {
		t.Error("worker started without mounted admission")
		return nil
	}
	if err := runDatabaseOrderOwnerWorkers(t.Context(), installed, http.NotFoundHandler(), work); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("unbound handler accepted: %v", err)
	}
	config.Owner.CNPG.Writer.Namespace.ClusterID = "other-cluster"
	config.Owner.CNPG.Admission.Namespace.ClusterID = "other-cluster"
	admission := databaseOrderRuntimeAdmission(t, config, installed)
	if err := runDatabaseOrderOwnerWorkers(t.Context(), installed, admission, work); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("foreign handler accepted: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runDatabaseOrderOwnerWorkers(ctx, installed, admission, work); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled runtime continued to activation: %v", err)
	}
}

func TestDatabaseOrderRuntimeDrainsMountedAdmissionOnExit(t *testing.T) {
	workerFailure := errors.New("worker failed")
	for _, tc := range []struct {
		name string
		want error
	}{
		{name: "scope withdrawn"},
		{name: "worker failed", want: workerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			running, withdraw := context.WithCancel(ctx)
			defer withdraw()
			config := databaseOrderRuntimeFixture()
			installed := databaseOrderMountedAdmission(t, config)
			first := databaseOrderRuntimeAdmission(t, config, installed)
			config.Owner.CNPG.Writer.Namespace.Scope.Address.EnvironmentID = "ien-00000000000000002"
			config.Owner.CNPG.Admission.Namespace = config.Owner.CNPG.Writer.Namespace
			second := databaseOrderRuntimeAdmission(t, config, installed)

			started, stopped, fail := make(chan struct{}), make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- runDatabaseOrderOwnerWorkers(running, installed, first, func(ctx context.Context) error {
					close(started)
					<-ctx.Done()
					close(stopped)
					return nil
				}, func(ctx context.Context) error {
					select {
					case <-fail:
						return workerFailure
					case <-ctx.Done():
						return nil
					}
				})
			}()
			waitDatabaseOrderRuntime(t, ctx, started)
			if release, err := installed.Activate(second); !errors.Is(err, dborderowner.ErrConflict) {
				if release != nil {
					release()
				}
				t.Fatalf("an active scope could be replaced: %v", err)
			}

			body := &blockedDatabaseOrderReview{started: make(chan struct{}), finish: make(chan struct{})}
			finish := sync.OnceFunc(func() { close(body.finish) })
			defer finish()
			request := httptest.NewRequest(http.MethodPost, dbordereffect.AdmissionPath+"?timeout=5s", body)
			request.Header.Set("Content-Type", "application/json")
			request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
			reviewed := make(chan struct{})
			go func() {
				installed.ServeHTTP(httptest.NewRecorder(), request)
				close(reviewed)
			}()
			waitDatabaseOrderRuntime(t, ctx, body.started)
			if tc.want == nil {
				withdraw()
			} else {
				close(fail)
			}
			waitDatabaseOrderRuntime(t, ctx, stopped)
			select {
			case err := <-done:
				t.Fatalf("runtime returned with a review in flight: %v", err)
			case <-time.After(25 * time.Millisecond):
			}
			finish()
			waitDatabaseOrderRuntime(t, ctx, reviewed)
			select {
			case err := <-done:
				if !errors.Is(err, tc.want) {
					t.Fatalf("runtime error = %v, want %v", err, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("runtime did not return after releasing the review")
			}
			if err := runDatabaseOrderOwnerWorkers(ctx, installed, second, func(context.Context) error { return nil }); err != nil {
				t.Fatalf("next scope could not acquire the drained admission: %v", err)
			}
		})
	}
}

func waitDatabaseOrderRuntime(t *testing.T, ctx context.Context, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-ctx.Done():
		t.Fatal("timed out waiting for the database owner runtime")
	}
}

type blockedDatabaseOrderReview struct{ started, finish chan struct{} }

func (r *blockedDatabaseOrderReview) Read([]byte) (int, error) {
	close(r.started)
	<-r.finish
	return 0, io.EOF
}

func databaseOrderRuntimeFixture() NativeDatabaseOrderRuntime {
	namespace := dbordereffect.NamespaceTarget{
		Scope: dborderowner.Scope{InstallationID: "install", Address: store.Address{
			AccountID: "tenant", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		}},
		ClusterID: "cluster", Namespace: databaseInfrastructureNamespace, NamespaceUID: "00000000-0000-4000-8000-000000000002",
	}
	writer := dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: "00000000-0000-4000-8000-000000000003"}
	return NativeDatabaseOrderRuntime{
		Owner: dborderbridge.NativeOwnerConfig{CNPG: dborderbridge.NativeCNPGAuthorities{
			Writer: dbordereffect.CNPGCreateClientConfig{Namespace: namespace, Writer: writer},
			Admission: dbordereffect.Config{Namespace: namespace, Writer: writer,
				VerifyNamespace: func(context.Context, dbordereffect.NamespaceTarget) error { return dborderowner.ErrDenied },
				ResolvePlan: func(context.Context, dbordereffect.CreateTarget, dbordereffect.WriterIdentity) (dbordereffect.CreatePlan, error) {
					return dbordereffect.CreatePlan{}, dborderowner.ErrDenied
				},
				SignPermit: func(context.Context, dbordereffect.CreateClaim) (dbordereffect.SignedCreatePermit, error) {
					return dbordereffect.SignedCreatePermit{}, dborderowner.ErrDenied
				},
				Consume: func(context.Context, dbordereffect.CreateClaim, dbordereffect.SignedCreatePermit) (dborderowner.EffectDispatch, error) {
					return dborderowner.EffectDispatch{}, dborderowner.ErrDenied
				},
			},
		}},
		PollInterval: time.Second, DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second,
	}
}

func databaseOrderMountedAdmission(t *testing.T, config NativeDatabaseOrderRuntime) *dbordereffect.CNPGInstallationAdmission {
	t.Helper()
	writer := config.Owner.CNPG.Writer
	installed, err := dbordereffect.NewCNPGInstallationAdmission(writer.Namespace, writer.Writer)
	if err != nil {
		t.Fatal(err)
	}
	return installed
}

func databaseOrderRuntimeAdmission(t *testing.T, config NativeDatabaseOrderRuntime, installed *dbordereffect.CNPGInstallationAdmission) http.Handler {
	t.Helper()
	if _, err := databaseOrderAdmissionListener(&config, installed); err != nil {
		t.Fatal(err)
	}
	handler, err := dbordereffect.New(config.Owner.CNPG.Admission)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestDatabaseOrderPollDropsPriorDiscoveryOnWithdrawal(t *testing.T) {
	coordinator := &orderPollingFixture{
		orders: []dborderbridge.SourceOrder{{Key: dborderowner.Key{RequestID: "notes"}}},
	}
	config := NativeDatabaseOrderRuntime{DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second}
	pollDatabaseOrders(t.Context(), coordinator, config)
	coordinator.discoveryError = dborderowner.ErrDenied
	pollDatabaseOrders(t.Context(), coordinator, config)
	if !slices.Equal(coordinator.attempts, []string{"notes"}) {
		t.Fatalf("poll reused an order after discovery was denied: %v", coordinator.attempts)
	}
}

func TestCNPGMetricsReuseOrderDiscoveryAndForgetWithdrawnCandidates(t *testing.T) {
	config := NativeDatabaseOrderRuntime{DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second}
	pending := make(chan []dborderbridge.SourceOrder, 1)
	coordinator := &orderPollingFixture{}
	poll := func() {
		t.Helper()
		publishCNPGMetricsCandidates(pending, pollDatabaseOrders(t.Context(), coordinator, config))
	}
	for _, name := range []string{"old", "current"} {
		coordinator.orders = []dborderbridge.SourceOrder{{Key: dborderowner.Key{RequestID: name}}}
		poll()
	}
	select {
	case newest := <-pending:
		if !slices.Equal(newest, coordinator.orders) {
			t.Fatalf("retained a stale database candidate: %v", newest)
		}
	default:
		t.Fatal("lost the latest candidate while metrics reconciliation was busy")
	}
	poll()
	coordinator.discoveryError = dborderowner.ErrDenied
	poll()
	if len(pending) != 0 || !slices.Equal(coordinator.attempts, []string{"old", "current", "current"}) {
		t.Fatal("denied discovery left pending work or repeated a database effect")
	}
	publishCNPGMetricsCandidates(nil, coordinator.orders)
}

func TestDatabaseOrderPollStopsBetweenAttempts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	coordinator := &orderPollingFixture{
		orders: []dborderbridge.SourceOrder{
			{Key: dborderowner.Key{RequestID: "notes"}},
			{Key: dborderowner.Key{RequestID: "analytics"}},
		},
		cancel: cancel,
	}
	pollDatabaseOrders(ctx, coordinator, NativeDatabaseOrderRuntime{DiscoveryTimeout: time.Second, ReconcileTimeout: time.Second})
	if !slices.Equal(coordinator.attempts, []string{"notes"}) {
		t.Fatalf("poll advanced another order after cancellation: %v", coordinator.attempts)
	}
}

type orderPollingFixture struct {
	orders         []dborderbridge.SourceOrder
	discoveryError error
	attempts       []string
	cancel         context.CancelFunc
}

func (f *orderPollingFixture) Discover(context.Context) ([]dborderbridge.SourceOrder, error) {
	return f.orders, f.discoveryError
}

func (f *orderPollingFixture) Reconcile(ctx context.Context, requestID string) (dborderbridge.Result, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		return dborderbridge.Result{}, dborderowner.ErrUnavailable
	}
	f.attempts = append(f.attempts, requestID)
	if f.cancel != nil {
		f.cancel()
	}
	return dborderbridge.Result{Stage: dborderbridge.AcceptedStage}, nil
}
