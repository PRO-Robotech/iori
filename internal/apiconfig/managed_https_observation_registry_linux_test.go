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
