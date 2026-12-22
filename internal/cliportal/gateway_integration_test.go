//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
)

func TestCompiledCLILoginThroughPortal(t *testing.T) {
	cliportal.ExerciseCompiledCLILogin(t, func(primary string, worker *httptest.Server, authority access.Authority) http.Handler {
		return testPortalGateway(t, primary, worker, authority)
	})
}

func testPortalGateway(t *testing.T, primary string, worker *httptest.Server, authority access.Authority) http.Handler {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(worker.Certificate())
	dest := platformgateway.Upstream{Origin: worker.URL, TLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	gateway, err := platformgateway.New(platformgateway.Hosts{
		Primary: primary, Registration: "registration.example.test", Vault: "vault.example.test", Kaname: "kaname.example.test:9096",
	}, map[platformgateway.Backend]platformgateway.Upstream{
		platformgateway.Iori: dest, platformgateway.Catalog: dest, platformgateway.Issuer: dest, platformgateway.Login: dest,
	}, platformgateway.NewPolicy(authority, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.CloseIdleConnections)

	return gateway
}
