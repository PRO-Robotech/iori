// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/store"
)

type metricsReaderFixture func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error)

func (f metricsReaderFixture) Read(ctx context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
	return f(ctx, address, query)
}

type metricsCoveredFixture struct {
	ApplicationMetricsReader
	readCovered func(context.Context, store.Address, appmetrics.Query) (appmetrics.Series, error)
}

func (f metricsCoveredFixture) ReadCovered(ctx context.Context, address store.Address, query appmetrics.Query) (appmetrics.Series, error) {
	return f.readCovered(ctx, address, query)
}

type metricsAccessFixture struct {
	revisionStatusReadFixture
	checks  int
	revoked bool
}

func (f *metricsAccessFixture) Check(_ context.Context, _ access.Actor, object, relation string) (bool, error) {
	if object != "iori_environment:"+f.address.EnvironmentID {
		return false, nil
	}
	if relation == readEnvironment {
		return true, nil
	}
	if relation == readRevisionStatus {
		f.checks++
		return !f.revoked, nil
	}
	return false, nil
}

func TestReadApplicationMetricsChecksExplicitCoverageWithoutFallback(t *testing.T) {
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}
	end := time.Now().Unix() - 10
	q := appmetrics.Query{Metric: appmetrics.RequestRate, Start: end - 120, End: end, Step: 30}
	coverage := []appmetrics.Interval{{Start: q.Start + 30, End: q.Start + 60}}
	for name, tc := range map[string]struct {
		alter func(*appmetrics.Series)
		err   error
		deny  bool
		code  codes.Code
	}{
		"partial empty series": {},
		"coverage absent":      {alter: func(s *appmetrics.Series) { s.Coverage = nil }, code: codes.Unavailable},
		"operation changed":    {alter: func(s *appmetrics.Series) { s.Metric = appmetrics.HTTP5xxRate }, code: codes.Unavailable},
		"unconfirmed samples": {alter: func(s *appmetrics.Series) {
			s.Samples = []appmetrics.Sample{{Timestamp: q.Start + 30, Value: 1}}
		}, code: codes.Unavailable},
		"read unavailable": {err: appmetrics.ErrUnavailable, code: codes.Unavailable},
		"access revoked":   {deny: true, code: codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := &metricsAccessFixture{revisionStatusReadFixture: revisionStatusReadFixture{address: address}}
			ctx := WithAttempt(t.Context(), access.Actor{SubjectID: "user:reader", ClientID: "reader"}, "metrics-read", "", store.PublicAudience)
			reads := 0
			reader := metricsCoveredFixture{
				ApplicationMetricsReader: metricsReaderFixture(func(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error) {
					t.Fatal("covered reader fell back to the legacy read")
					return nil, appmetrics.ErrUnavailable
				}),
				readCovered: func(_ context.Context, got store.Address, query appmetrics.Query) (appmetrics.Series, error) {
					reads++
					if got != address || query != q || fixture.checks != 1 {
						t.Fatalf("backend did not receive the authorized operation: %+v %+v checks=%d", got, query, fixture.checks)
					}
					fixture.revoked = tc.deny
					result := appmetrics.Series{Query: query, Coverage: slices.Clone(coverage)}
					if tc.alter != nil {
						tc.alter(&result)
					}
					return result, tc.err
				},
			}
			base := &Service{repo: fixture, authority: fixture, registration: fixture}
			svc, err := base.WithApplicationMetrics(reader)
			if err != nil {
				t.Fatal(err)
			}
			series, err := svc.ReadApplicationMetrics(ctx, address.EnvironmentID, q)
			if reads != 1 || fixture.checks != 2 || status.Code(err) != tc.code {
				t.Fatalf("result=%+v error=%v reads=%d checks=%d", series, err, reads, fixture.checks)
			}
			if tc.code == codes.OK {
				if series.Query != q || series.Samples == nil || len(series.Samples) != 0 || !slices.Equal(series.Coverage, coverage) {
					t.Fatalf("lost verified coverage for an empty series: %+v", series)
				}
			} else if series.Coverage != nil || series.Samples != nil ||
				tc.code == codes.Unavailable && apierror.SourceOf(err) != apierror.SourceVictoriaMetrics {
				t.Fatalf("unavailable operation disclosed a result or changed its dependency status: %+v %v", series, err)
			}
		})
	}
}

func TestReadApplicationMetricsLeavesLegacyCoverageUnknown(t *testing.T) {
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021"}
	fixture := &metricsAccessFixture{revisionStatusReadFixture: revisionStatusReadFixture{address: address}}
	ctx := WithAttempt(t.Context(), access.Actor{SubjectID: "user:reader", ClientID: "reader"}, "metrics-read", "", store.PublicAudience)
	end := time.Now().Unix() - 10
	q := appmetrics.Query{Metric: appmetrics.RequestRate, Start: end - 120, End: end, Step: 30}
	base := &Service{repo: fixture, authority: fixture, registration: fixture}
	svc, err := base.WithApplicationMetrics(metricsReaderFixture(func(_ context.Context, got store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
		if got != address || query != q || fixture.checks != 1 {
			t.Fatalf("legacy backend received wrong operation: %+v %+v", got, query)
		}
		return []appmetrics.Sample{{Timestamp: q.Start, Value: 0}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	series, err := svc.ReadApplicationMetrics(ctx, address.EnvironmentID, q)
	if err != nil || series.Query != q || fixture.checks != 2 || series.Coverage != nil ||
		!slices.Equal(series.Samples, []appmetrics.Sample{{Timestamp: q.Start, Value: 0}}) {
		t.Fatalf("legacy read changed: %+v checks=%d error=%v", series, fixture.checks, err)
	}
}
