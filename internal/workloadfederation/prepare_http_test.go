// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestPrepareProtectedHTTPSConfinesDeliveryToSealedFileSet(t *testing.T) {
	approval := brokerApproval()
	const path = "db/data/credentials"
	const version = "9223372036854775807"
	config := workloaddelivery.Config{Version: 1, Scope: approval.Scope, Issuer: "https://kaname.test",
		KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", SubjectTokenAudience: approval.ProfileTokenAudience,
		VaultAudience: approval.VaultAudience, SubjectID: "service_account:" + approval.ServiceAccountID, KeyID: approval.ClientID,
		Bindings: []workloaddelivery.Binding{{Reference: workloaddelivery.Reference{Path: path, Version: version},
			Kind: "database", Key: "password", FileName: "db-password"}},
	}
	for _, test := range []struct {
		name    string
		files   []workloaddelivery.Value
		failure error
	}{
		{"exact set", []workloaddelivery.Value{{FileName: "db-password", Version: 9223372036854775807, Value: ""}}, nil},
		{"wrong version", []workloaddelivery.Value{{FileName: "db-password", Version: 17, Value: "unexpected"}}, workloaddelivery.ErrVault},
		{"extra file", []workloaddelivery.Value{{FileName: "db-password", Version: 9223372036854775807},
			{FileName: "unexpected", Version: 1, Value: "unexpected"}}, workloaddelivery.ErrVault},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				servePrepare(w, r, func(_ context.Context, query ApprovalQuery, profile, federation []byte) ([]workloaddelivery.Value, error) {
					if query != approval.Query || string(profile) != "projected.profile.jwt" || string(federation) != "projected.federation.jwt" {
						t.Error("delivery owner did not receive its exact locator and two assertions")
						return nil, ErrApprovalDenied
					}
					return append([]workloaddelivery.Value(nil), test.files...), nil
				})
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			values, err := workloaddelivery.PrepareProtected(t.Context(), config, server.URL, roots, approval.Query.PodName,
				approval.Query.PodUID, approval.Query.MaterialDigest, []byte("projected.profile.jwt"), []byte("projected.federation.jwt"))
			if err != test.failure {
				t.Fatalf("got delivery error %v, want %v", err, test.failure)
			}
			if err != nil && values != nil || err == nil && (len(values) != 1 || values[0] != test.files[0]) {
				t.Fatal("launcher accepted a partial or altered file set")
			}
		})
	}
}
