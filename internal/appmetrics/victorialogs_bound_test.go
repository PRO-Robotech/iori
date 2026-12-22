// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"context"
	"crypto/tls"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestReadBoundRejectsInvalidArgumentsBeforeLoadingCredentials(t *testing.T) {
	tlsConfig, roots := victoriaStatsProxyTestCredentials(t, observabilityhttp.VictoriaStatsProxyClientURI, nil)
	tlsConfig.RootCAs = roots
	var loads atomic.Int32
	client, err := NewBoundVictoriaLogs("iori-kind", func() (*tls.Config, error) {
		loads.Add(1)
		return tlsConfig, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	query := victoriaQuery(RequestRate)
	window := RouteWindow{Digest: strings.Repeat("a", 64), Start: query.Start, End: query.End}
	type read struct {
		ctx     context.Context
		scope   store.Address
		query   Query
		tenant  registry.Tenant
		windows []RouteWindow
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, change := range map[string]func(*read){
		"nil context":     func(r *read) { r.ctx = nil },
		"canceled":        func(r *read) { r.ctx = canceled },
		"account":         func(r *read) { r.scope.AccountID = `foreign" OR *` },
		"project":         func(r *read) { r.scope.ProjectID = "" },
		"application":     func(r *read) { r.scope.ApplicationID = "another-app" },
		"environment":     func(r *read) { r.scope.EnvironmentID = "test" },
		"metric":          func(r *read) { r.query.Metric = "status" },
		"step":            func(r *read) { r.query.Step = 1 },
		"future":          func(r *read) { r.query.End = time.Now().Add(time.Hour).Unix() },
		"range limit":     func(r *read) { r.query.Start = r.query.End - 25*60*60 },
		"sample limit":    func(r *read) { r.query.Start, r.query.Step = r.query.End-24*60*60, 15 },
		"tenant account":  func(r *read) { r.tenant.AccountID = 0 },
		"tenant project":  func(r *read) { r.tenant.ProjectID = 0 },
		"empty windows":   func(r *read) { r.windows = nil },
		"window limit":    func(r *read) { r.windows = make([]RouteWindow, maxRouteWindows+1) },
		"before query":    func(r *read) { r.windows[0].Start-- },
		"after query":     func(r *read) { r.windows[0].End++ },
		"empty window":    func(r *read) { r.windows[0].End = r.windows[0].Start },
		"reversed window": func(r *read) { r.windows[0].End = r.windows[0].Start - 1 },
		"prefixed digest": func(r *read) { r.windows[0].Digest = "sha256:" + window.Digest },
		"uppercase":       func(r *read) { r.windows[0].Digest = strings.ToUpper(window.Digest) },
		"digest length":   func(r *read) { r.windows[0].Digest = window.Digest[1:] },
		"digest syntax":   func(r *read) { r.windows[0].Digest = strings.Repeat("a", 63) + `"` },
		"duplicate":       func(r *read) { r.windows = append(r.windows, window) },
		"overlap": func(r *read) {
			r.windows = append([]RouteWindow{{Digest: window.Digest, Start: window.Start + 1, End: window.End}}, r.windows...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := read{t.Context(), address, query, registry.Tenant{AccountID: 17, ProjectID: 31}, []RouteWindow{window}}
			change(&r)
			got, err := client.ReadBound(r.ctx, r.scope, r.query, r.tenant, r.windows)
			if got != nil || err != ErrUnavailable || loads.Load() != 1 {
				t.Fatalf("samples %v, error %v, credential loads %d", got, err, loads.Load())
			}
		})
	}
	legacy, err := NewVictoriaLogs(observabilityhttp.VictoriaStatsURL, "iori-kind", func() (*tls.Config, error) {
		return tlsConfig, nil
	}, func(context.Context, store.Address) (registry.Tenant, bool, error) {
		t.Fatal("bound read reached the legacy tenant resolver")
		return registry.Tenant{}, false, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := legacy.ReadBound(t.Context(), address, query, registry.Tenant{AccountID: 17, ProjectID: 31}, []RouteWindow{window}); got != nil || err != ErrUnavailable {
		t.Fatalf("bound read accepted a legacy backend: %v, %v", got, err)
	}
}

func TestRouteWindowsAllowAdjacencyAndParallelComponentsWithoutChangingTheInput(t *testing.T) {
	query := victoriaQuery(RequestRate)
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	early := RouteWindow{first, query.Start, query.Start + 10}
	late := RouteWindow{first, query.Start + 10, query.End}
	parallel := RouteWindow{second, query.Start, query.End}
	input := []RouteWindow{late, parallel, early}
	snapshot := slices.Clone(input)
	got, ok := orderedRouteWindows(query, input)
	if !ok || !slices.Equal(got, []RouteWindow{early, late, parallel}) || !slices.Equal(input, snapshot) {
		t.Fatalf("sorted windows %v, input %v, valid %v", got, input, ok)
	}
}

func TestBoundVictoriaLogsRequiresTheProxyComponentIdentity(t *testing.T) {
	correct, roots := victoriaStatsProxyTestCredentials(t, observabilityhttp.VictoriaStatsProxyClientURI, nil)
	correct.RootCAs = roots
	api, _ := victoriaStatsProxyTestCredentials(t, "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy", roots)
	otherProxyRole, _ := victoriaStatsProxyTestCredentials(t, "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal", roots)
	wrongKey := &tls.Config{RootCAs: roots, Certificates: slices.Clone(correct.Certificates)}
	wrongKey.Certificates[0].PrivateKey = api.Certificates[0].PrivateKey
	for name, withoutIdentity := range map[string]*tls.Config{
		"server trust only":    {RootCAs: roots},
		"unverified TLS":       {RootCAs: roots, InsecureSkipVerify: true, Certificates: correct.Certificates},
		"API identity":         api,
		"different Proxy role": otherProxyRole,
		"different key":        wrongKey,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewBoundVictoriaLogs("iori-kind", func() (*tls.Config, error) { return withoutIdentity, nil }); err == nil {
				t.Fatal("accepted credentials outside the Proxy statistics profile")
			}
		})
	}
}
