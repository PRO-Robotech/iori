// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// This transport models only the Agent's injection of its own temporary
// credential. It is limited to the release daemon's loopback test listener.
// The daemon itself enforces namespacing, ACLs and the role schema.
type nativeRouteAgent struct {
	destination *url.URL
	client      *http.Client
	token       string
}

func (a nativeRouteAgent) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "http" || request.URL.Host != "localhost" || request.Header.Get("X-Vault-Request") != "true" ||
		request.Header.Get("X-Vault-Namespace") != kubeobserve.ManagedHTTPSVaultNamespace || request.Header.Get("X-Vault-Token") != "" ||
		a.destination.Hostname() != "127.0.0.1" || a.destination.Scheme != "http" || a.token == "" {
		return nil, errors.New("invalid test Agent destination or request")
	}
	r := request.Clone(request.Context())
	r.URL.Scheme, r.URL.Host, r.Host = a.destination.Scheme, a.destination.Host, a.destination.Host
	r.Header.Set("X-Vault-Token", a.token)
	return a.client.Transport.RoundTrip(r)
}

func checkNativeManagedIssuer(t *testing.T, ctx context.Context, bao baoClient, bootstrap string, root *x509.Certificate) {
	t.Helper()
	const suffix = "prt-envoy.svc.cluster.local"
	u, err := url.Parse(bao.origin)
	if err != nil {
		t.Fatal(err)
	}
	newAgent := func(policy string) *http.Client {
		t.Helper()
		var reply struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			}
		}
		payload, err := json.Marshal(map[string]any{"policies": []string{policy}, "no_default_policy": true, "ttl": "1m", "type": "batch"})
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, kubeobserve.ManagedHTTPSVaultNamespace+"/auth/token/create", bootstrap, payload, &reply); err != nil || reply.Auth.ClientToken == "" {
			t.Fatalf("no scoped %s token on the test daemon: %v", policy, err)
		}
		return &http.Client{Transport: nativeRouteAgent{u, bao.http, reply.Auth.ClientToken}, Timeout: bao.http.Timeout, CheckRedirect: bao.http.CheckRedirect}
	}
	owner := &ManagedHTTPSIssuerOwner{reader: newAgent(ManagedHTTPSIssuerReaderRole), writer: newAgent(ManagedHTTPSIssuerOwnerRole), signingRoot: root}
	authority, err := owner.verifyRouteIssuerAuthority(ctx, suffix)
	if err != nil {
		t.Fatal(err)
	}
	const ns, sa = "acc0123456789abcdefg", "iori-web-0123456789abcdef0123456789abcdef"
	roles, err := routeIssuerOpenBaoRoles(kubeobserve.ManagedHTTPSIssuerPlan{
		Namespace: ns, ServiceAccount: sa, Name: "bao-" + sa, HostSuffix: suffix, Hostname: sa + "." + suffix,
		SignPath: managedHTTPSRouteSignPrefix + ns + "-" + sa,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		checks := 0
		for range 2 {
			if err := owner.ensureRouteIssuerRole(ctx, role, func(c context.Context) error { checks++; return c.Err() }); err != nil {
				t.Fatalf("ensure scoped role %s: %v", role.path, err)
			}
		}
		if checks != 1 {
			t.Fatal("reconciliation rewrote an existing role")
		}
		if _, err := routeIssuerBaoRequest(ctx, owner.reader, http.MethodPost, role.path, role.parameters); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
			t.Fatalf("expected a read-only Agent for %s, got %v", role.path, err)
		}
	}
}
