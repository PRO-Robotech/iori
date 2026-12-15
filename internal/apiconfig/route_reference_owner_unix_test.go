//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRouteReferenceListenerAuthenticatesTheInstalledKey(t *testing.T) {
	const callerURI = "spiffe://installed.test/iori/route-reference-client"
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	serverMaterial := effectTestCertificate(t, dir, ca, caKey, "route-owner", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	caller := effectTestCertificate(t, dir, ca, caKey, "route-caller", callerURI, x509.ExtKeyUsageClientAuth, 3)
	otherKey := effectTestCertificate(t, dir, ca, caKey, "route-other-key", callerURI, x509.ExtKeyUsageClientAuth, 4)
	fingerprint := sha256.Sum256(scopedOwnerTestLeaf(t, caller).RawSubjectPublicKeyInfo)
	listener := effectTestListener(t)
	cfg := routeReferenceConfiguration{
		Listen: ControllerListener{Address: listener.Addr().String(), ClientCAFile: ca,
			CertificateFile: serverMaterial.CertificateFile, KeyFile: serverMaterial.KeyFile},
		Caller: routeReferenceCaller{URI: callerURI, SPKISHA256: hex.EncodeToString(fingerprint[:])},
	}
	server, peer, err := cfg.openListener(time.Second)
	if err != nil || peer.URI != callerURI || peer.SPKISHA256 != fingerprint {
		t.Fatalf("could not open enrolled route listener: %v", err)
	}
	server.Handler = http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	})
	effectTestServe(t, server, listener)
	for _, test := range []struct {
		name string
		cert MTLS
		max  uint16
		pass bool
	}{
		{name: "enrolled key with TLS 1.3", cert: caller, pass: true},
		{name: "different key with same issuer and URI", cert: otherKey},
		{name: "TLS 1.2", cert: caller, max: tls.VersionTLS12},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, err := test.cert.Load()
			if err != nil {
				t.Fatal(err)
			}
			trust.MaxVersion = test.max
			transport := &http.Transport{TLSClientConfig: trust}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			response, err := client.Get("https://" + listener.Addr().String())
			if err != nil {
				if test.pass {
					t.Fatal(err)
				}
				return
			}
			defer response.Body.Close()
			if !test.pass || response.StatusCode != http.StatusNoContent {
				t.Fatalf("unexpected response status %d", response.StatusCode)
			}
		})
	}
}

func TestRouteReferenceProbeReadsOnlyPublishedExactSelectors(t *testing.T) {
	address := store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	binding := kubeobserve.RouteReferenceBinding{
		InstallationID: "kind-a", Address: kubeobserve.RouteReferenceAddress(address),
		ComponentID: "app", RouteID: "public-web", RouteVersion: "v1",
		HTTPRoute:       kubeobserve.RouteReferenceObject{Namespace: address.AccountID, Name: "route", UID: "00000000-0000-0000-0000-000000000001"},
		Gateway:         kubeobserve.RouteReferenceObject{Namespace: address.AccountID, Name: "gateway", UID: "00000000-0000-0000-0000-000000000002"},
		GatewayClass:    kubeobserve.RouteReferenceObject{Name: "envoy", UID: "00000000-0000-0000-0000-000000000003"},
		Service:         kubeobserve.RouteReferenceObject{Namespace: address.AccountID, Name: "app", UID: "00000000-0000-0000-0000-000000000004"},
		ControllerName:  "gateway.envoyproxy.io/prt-envoy",
		ListenerName:    "https",
		Hostname:        "demo.example.test",
		TLSSecretName:   "edge-tls",
		BackendProtocol: "http",
		ServicePort:     8080,
	}
	cfg := routeReferenceConfiguration{InstallationID: binding.InstallationID, Bindings: []kubeobserve.RouteReferenceBinding{binding}}
	index, err := cfg.indexBindings()
	if err != nil {
		t.Fatal(err)
	}
	query := service.RouteQuery{Address: address, ComponentID: binding.ComponentID, RouteID: binding.RouteID, RouteVersion: binding.RouteVersion}
	wrongVersion, wrongAccount := query, query
	wrongVersion.RouteVersion = "stale"
	wrongAccount.Address.AccountID = "account-b"
	calls := 0
	probe := routeReferenceProbe(index, func(_ context.Context, got []kubeobserve.RouteReferenceBinding) ([]kubeobserve.RouteReferenceState, error) {
		calls++
		if len(got) != 1 || got[0] != binding {
			t.Fatalf("read unexpected Kubernetes binding: %v", got)
		}
		return []kubeobserve.RouteReferenceState{kubeobserve.RouteReferenceConfirmed}, nil
	})
	request := referencemeta.RouteRequest{Queries: []service.RouteQuery{wrongAccount, query, wrongVersion}}
	results, err := probe(t.Context(), request)
	if err != nil || calls != 1 || len(results) != 3 || results[0].State != referencemeta.RouteRejected ||
		results[1].State != referencemeta.RouteAdmitted || results[2].State != referencemeta.RouteRejected {
		t.Fatalf("unexpected route decisions: %v %v", results, err)
	}
	if _, err := probe(t.Context(), referencemeta.RouteRequest{Queries: []service.RouteQuery{wrongVersion}}); err != nil || calls != 1 {
		t.Fatalf("an unpublished version caused a Kubernetes read: %v", err)
	}
	unavailable := routeReferenceProbe(index, func(context.Context, []kubeobserve.RouteReferenceBinding) ([]kubeobserve.RouteReferenceState, error) {
		return nil, errors.New("connection lost")
	})
	if results, err := unavailable(t.Context(), request); results != nil || err == nil {
		t.Fatalf("partial route decisions escaped an unavailable batch: %v %v", results, err)
	}
	cfg.Bindings = append(cfg.Bindings, binding)
	if _, err := cfg.indexBindings(); err == nil {
		t.Fatal("duplicate route binding was accepted")
	}
}
