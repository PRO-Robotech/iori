// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"crypto/tls"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMutualDialRequiresPairRequestAndCurrentPermission(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    tls.ClientAuthType
		permits int32
		want    bool
	}{
		{"server only", tls.NoClientCert, 2, false},
		{"withdrawn before client certificate", tls.RequireAndVerifyClientCert, 0, false},
		{"withdrawn at handshake completion", tls.RequireAndVerifyClientCert, 1, false},
		{"current", tls.RequireAndVerifyClientCert, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := testOwnerTLSConfig(t, false, tc.mode, func(http.ResponseWriter, *http.Request) {
				t.Error("handshake opened an application request")
			})
			base := &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: source.RootCAs,
				Certificates: []tls.Certificate{source.ClientCertificate},
			}
			var calls atomic.Int32
			conn, err := DialMutualTLS(t.Context(), "tcp", strings.TrimPrefix(source.Origin, "https://"), nil,
				base, func() bool { return calls.Add(1) <= tc.permits })
			if conn != nil {
				defer conn.Close()
			}
			if (err == nil) != tc.want || (conn != nil) != tc.want || base.GetClientCertificate != nil {
				t.Fatalf("returned connection %t, error %v, mutated caller %t", conn != nil, err, base.GetClientCertificate != nil)
			}
		})
	}
}
