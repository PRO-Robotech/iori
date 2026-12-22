// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
	"github.com/PRO-Robotech/iori/internal/store"
)

// Exercise the client wire format and both ingress handlers. Kaname, the
// registration repository and the metrics reader are local test doubles.
func TestApplicationMetricsClientThroughGateway(t *testing.T) {
	end := time.Now().Unix() - 60
	q := appmetrics.Query{Metric: appmetrics.RequestRate, Start: end - 300, End: end, Step: 30}
	for _, tc := range []struct {
		name   string
		after  error
		status int
	}{
		{"read", nil, http.StatusOK},
		{"credential revoked during read", access.ErrUnauthenticated, http.StatusUnauthorized},
		{"authority unavailable after read", access.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gatewayIAM := &metricsAuthorization{t: t, initial: true}
			apiIAM := &metricsAuthorization{t: t, initial: true, afterErr: tc.after}
			repo := &metricsRepository{address: metricsAddress}
			reads := 0
			edge := metricsTestEdge(t, apiIAM, repo, func(_ context.Context, address store.Address, query appmetrics.Query) ([]appmetrics.Sample, error) {
				reads++
				if address != metricsAddress || query != q {
					t.Error("unexpected scope or query received by the metrics reader")
				}
				apiIAM.active = true
				return []appmetrics.Sample{{Timestamp: q.Start, Value: 123.25}}, nil
			})
			api := httptest.NewTLSServer(edge)
			t.Cleanup(api.Close)
			trust := x509.NewCertPool()
			trust.AddCert(api.Certificate())
			backend := platformgateway.Upstream{Origin: api.URL, TLS: &tls.Config{RootCAs: trust}}
			front := httptest.NewUnstartedServer(nil)
			t.Cleanup(front.Close)
			hosts := platformgateway.Hosts{Primary: front.Listener.Addr().String(), Registration: "registration.example.test",
				Vault: "vault.example.test", Kaname: "kaname.example.test:9096"}
			gateway, err := platformgateway.New(hosts, map[platformgateway.Backend]platformgateway.Upstream{
				platformgateway.Iori: backend, platformgateway.Login: backend, platformgateway.Issuer: backend, platformgateway.Catalog: backend,
			}, platformgateway.NewPolicy(gatewayIAM, nil))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(gateway.CloseIdleConnections)
			front.Config.Handler = gateway
			front.StartTLS()
			roots := x509.NewCertPool()
			roots.AddCert(front.Certificate())
			client, err := ioriclient.New(ioriclient.Config{
				Origin: front.URL, Roots: roots,
				Credentials: func(context.Context) (ioriclient.Credential, error) {
					return ioriclient.Credential{Bearer: "verified-metrics-bearer", SubjectID: "user:usr-00000000000000005", ClientID: "portal"}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			series, meta, err := client.ReadApplicationMetrics(t.Context(), metricsAddress.EnvironmentID, q)
			front.Close()
			api.Close()
			if meta.HTTPStatus != tc.status || (err == nil) != (tc.after == nil) || reads != 1 ||
				!slices.Equal(gatewayIAM.checks, []string{"v_readrevisionstatus"}) ||
				!slices.Equal(apiIAM.checks, []string{"v_readrevisionstatus", "v_readrevisionstatus"}) {
				t.Fatalf("HTTP %d, read error %v, backend calls %d, gateway checks %v, API checks %v",
					meta.HTTPStatus, err, reads, gatewayIAM.checks, apiIAM.checks)
			}
			if tc.after != nil {
				if len(series.Samples) != 0 {
					t.Fatal("metrics escaped after the final authorization failed")
				}
				return
			}
			if series.Query != q || !slices.Equal(series.Samples, []appmetrics.Sample{{Timestamp: q.Start, Value: 123.25}}) {
				t.Fatal("client received a different metric or evaluation grid")
			}
		})
	}
}
