// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestManagedHTTPSMetricsRegistryRequiresExplicitRelease(t *testing.T) {
	cert, _ := writeInstallationCertificate(t, protectedFixtureDir(t))
	certificate, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificate) {
		t.Fatal("could not load the fixture certificate")
	}
	reader := kubeobserve.RouteReferenceReaderConfig{
		Origin: "https://kube.fixture.test", RootCAs: roots, Timeout: time.Second,
		Credentials: func(context.Context) (string, error) { return "unused-fixture-token", nil },
	}
	for _, test := range []struct {
		name, release string
		wantMirror    bool
		wantError     error
	}{
		{name: "legacy"},
		{name: "metrics mirror", release: "iori-site", wantMirror: true},
		{name: "foreign path", release: "prt-observability/iori", wantError: kubeobserve.ErrInvalidConfig},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := &assignmentManagedHTTPSRuntime{}
			defer runtime.close()
			err := runtime.openObservationRegistry(reader, &assignmentObservationRegistry{
				ConfigMapUID: "a7abf8c8-1683-462b-9ae2-738a0d031908", ReleaseName: test.release,
			})
			if !errors.Is(err, test.wantError) || runtime.registry == nil ||
				(runtime.metricsRegistry != nil) != test.wantMirror || (runtime.metricsMirror != nil) != test.wantMirror {
				t.Fatalf("observation configuration: registry=%t, mirror=%t, error %v", runtime.registry != nil, runtime.metricsMirror != nil, err)
			}
		})
	}
}

func TestManagedHTTPSMetricsMirrorRetriesWithTheInstallationRun(t *testing.T) {
	seed, err := observationregistry.New().Encode()
	if err != nil {
		t.Fatal(err)
	}
	primary := &metricsRunStore{record: kubeobserve.ObservationRegistryRecord{
		UID: "a7abf8c8-1683-462b-9ae2-738a0d031908", ResourceVersion: "seed", JSON: string(seed),
	}}
	committed := make(chan struct{})
	destination := &metricsRunStore{
		record: kubeobserve.ObservationRegistryRecord{
			UID: "a7abf8c8-1683-462b-9ae2-738a0d031909", ResourceVersion: "seed", JSON: string(seed),
		},
		write: func(attempt int) error {
			if attempt == 1 {
				return errors.New("temporary destination failure")
			}
			close(committed)
			return nil
		},
	}
	mirror, err := observationregistry.NewMetricsMirror(primary, destination, primary.record.UID)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &assignmentManagedHTTPSRuntime{metricsMirror: mirror}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stopped := errors.New("installation stopped after retry")
	run := runtime.withMetricsMirror(func(ctx context.Context, _ func(assignmentcontroller.Event), _ func(error)) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-committed:
			return stopped
		}
	}, time.Millisecond)
	if err := run(ctx, nil, nil); !errors.Is(err, stopped) || primary.attempts != 1 || destination.attempts != 2 ||
		!strings.Contains(destination.record.JSON, `"metric_projection":`) {
		t.Fatalf("installation returned %v, primary attempts %d, destination attempts %d", err, primary.attempts, destination.attempts)
	}
}

func TestManagedHTTPSMetricsRetiresOnlyTheMissingComponentAfterRecheck(t *testing.T) {
	address := kubeobserve.RouteReferenceAddress{AccountID: "acc0123456789abcdefg", ProjectID: "project",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	web := kubeobserve.ManagedHTTPSAccessLogBinding{
		Digest: strings.Repeat("a", 64), InstallationID: "installation", ClusterID: "cluster", ComponentID: "web", Address: address,
		NamespaceUID: managedHTTPSFixtureNS, DeploymentUID: managedHTTPSFixtureWorkload,
		Gateway:           kubeobserve.RouteReferenceObject{Namespace: address.AccountID, Name: "web", UID: "a7abf8c8-1683-462b-9ae2-738a0d031918"},
		HTTPRoute:         kubeobserve.RouteReferenceObject{Namespace: address.AccountID, Name: "web", UID: "a7abf8c8-1683-462b-9ae2-738a0d031919"},
		GatewayGeneration: 1, HTTPRouteGeneration: 1,
		Revision: kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 7, TargetsDigest: "sha256:" + strings.Repeat("c", 64)},
	}
	removed := web
	removed.ComponentID, removed.Digest = "other-web", strings.Repeat("b", 64)
	removed.DeploymentUID = "a7abf8c8-1683-462b-9ae2-738a0d031920"
	removed.Gateway.Name, removed.Gateway.UID = "other-web", "a7abf8c8-1683-462b-9ae2-738a0d031921"
	removed.HTTPRoute.Name, removed.HTTPRoute.UID = "other-web", "a7abf8c8-1683-462b-9ae2-738a0d031922"
	view := observationregistry.New()
	for _, binding := range []kubeobserve.ManagedHTTPSAccessLogBinding{web, removed} {
		var err error
		view, err = view.Upsert(binding, observationregistry.Tenant{AccountID: 1, ProjectID: 1})
		if err != nil {
			t.Fatal(err)
		}
	}
	initial, err := view.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		stillAbsent bool
		wantErr     error
	}{
		{name: "second read confirms deletion", stillAbsent: true},
		{name: "route replaced before commit"},
		{name: "second read loses access", wantErr: kubeobserve.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &metricsRunStore{record: kubeobserve.ObservationRegistryRecord{
				UID: "a7abf8c8-1683-462b-9ae2-738a0d031908", ResourceVersion: "seed", JSON: string(initial),
			}}
			var webReads, removedReads int
			check := func(_ context.Context, route kubeobserve.RouteReferenceObject) (bool, error) {
				switch route {
				case web.HTTPRoute:
					webReads++
					return false, nil
				case removed.HTTPRoute:
					removedReads++
					if removedReads == 1 {
						return true, nil
					}
					return test.stillAbsent, test.wantErr
				default:
					t.Fatalf("retirement checked a different route identity: %+v", route)
					return false, nil
				}
			}
			cursor, err := retireMissingManagedHTTPSMetrics(t.Context(), store, web.InstallationID, web.ClusterID, "", time.Now(), check)
			if !errors.Is(err, test.wantErr) || webReads != 1 || removedReads != 2 || cursor != removed.Digest || (store.attempts == 1) != test.stillAbsent {
				t.Fatalf("retirement reads=%d/%d, writes=%d, cursor=%q, error=%v", webReads, removedReads, store.attempts, cursor, err)
			}
			current, err := observationregistry.Decode([]byte(store.record.JSON))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := current.LookupRoute(web.Digest, web.Gateway.Namespace, web.Gateway.Name, web.HTTPRoute.Namespace, web.HTTPRoute.Name); !ok {
				t.Fatal("retirement removed the surviving component")
			}
			if _, ok := current.LookupRoute(removed.Digest, removed.Gateway.Namespace, removed.Gateway.Name, removed.HTTPRoute.Namespace, removed.HTTPRoute.Name); ok == test.stillAbsent {
				t.Fatalf("removed component is present=%v, confirmed absent=%v", ok, test.stillAbsent)
			}
		})
	}
}

type metricsRunStore struct {
	record   kubeobserve.ObservationRegistryRecord
	attempts int
	write    func(int) error
}

func (s *metricsRunStore) Read(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
	return s.record, nil
}

func (s *metricsRunStore) CompareAndSwap(_ context.Context, before kubeobserve.ObservationRegistryRecord, data string) error {
	if before.UID != s.record.UID || before.ResourceVersion != s.record.ResourceVersion {
		return kubeobserve.ErrObservationRegistryConflict
	}
	s.attempts++
	if s.write != nil {
		if err := s.write(s.attempts); err != nil {
			return err
		}
	}
	s.record.ResourceVersion = kubeobserve.ResourceVersion(strconv.Itoa(s.attempts))
	s.record.JSON = data
	return nil
}
