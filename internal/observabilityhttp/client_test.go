// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observabilityhttp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
)

type queryTransport func(*http.Request) (*http.Response, error)

func (fn queryTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestNativeQueryTenantBoundaries(t *testing.T) {
	direct := &ApplicationTenant{Victoria: contract.Tenant{AccountID: 17, ProjectID: 34}}
	legacy := &ApplicationTenant{AccountID: "account-0001", ApplicationID: "iap-00000000000000001"}
	mixed := *legacy
	mixed.Victoria = direct.Victoria
	for _, endpoint := range []string{VictoriaLogsURL, VictoriaStatsURL, VictoriaExportURL, "https://reader.internal/select/logsql/query"} {
		t.Run(endpoint, func(t *testing.T) {
			sent := 0
			c := Client{endpoint: endpoint, replyType: "application/json", maxReplyBytes: 64, http: &http.Client{Transport: queryTransport(func(r *http.Request) (*http.Response, error) {
				sent++
				if endpoint == VictoriaLogsURL || endpoint == VictoriaStatsURL {
					if r.Header.Get("AccountID") != "17" || r.Header.Get("ProjectID") != "34" || r.Header.Get("X-Iori-Account-Id") != "" || r.Header.Get("X-Iori-Application-Id") != "" {
						t.Fatal("wrong VictoriaLogs tenant headers")
					}
				} else if r.Header.Get("AccountID") != "" || r.Header.Get("ProjectID") != "" {
					t.Fatal("unexpected VictoriaLogs tenant")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})}}
			for _, profile := range []*ApplicationTenant{nil, {}, {Victoria: contract.Tenant{AccountID: 17}}, {Victoria: contract.Tenant{ProjectID: 34}}, legacy, &mixed, direct} {
				valid := false
				switch endpoint {
				case VictoriaLogsURL, VictoriaStatsURL:
					valid = profile == direct
				case VictoriaExportURL:
					valid = profile == nil
				default:
					valid = profile == nil || profile == legacy
				}
				before := sent
				_, err := c.PostForm(t.Context(), nil, profile)
				if valid && (err != nil || sent != before+1) || !valid && (!errors.Is(err, ErrUnavailable) || sent != before) {
					t.Fatalf("profile %+v, sent %d, error %v", profile, sent-before, err)
				}
			}
		})
	}
}

func TestVictoriaTLSOnlyPresentsServerTrust(t *testing.T) {
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	input := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: fixture.TLS.Certificates}
	out, err := verifiedClientTLS(input, true)
	if err != nil || out.MinVersion != tls.VersionTLS13 || len(out.Certificates) != 0 || out.GetClientCertificate != nil || out.InsecureSkipVerify || !out.RootCAs.Equal(roots) {
		t.Fatal("direct Victoria TLS must verify the server without sending client credentials")
	}
	input.InsecureSkipVerify = true
	if _, err := verifiedClientTLS(input, true); err == nil {
		t.Fatal("accepted unverified TLS")
	}
}
