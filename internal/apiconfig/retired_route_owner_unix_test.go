//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
	"time"
)

func TestRetiredRouteOwnerListenerPinsOnlyConfiguredClients(t *testing.T) {
	const readerURI = "spiffe://installed.test/iori/retired-route"
	const controllerURI = "spiffe://installed.test/controller/retired-route"
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, ca, caKey, "retired-route-server", effectTestServerURI, x509.ExtKeyUsageServerAuth, 2)
	reader := effectTestCertificate(t, directory, ca, caKey, "retired-route-reader", readerURI, x509.ExtKeyUsageClientAuth, 3)
	controller := effectTestCertificate(t, directory, ca, caKey, "retired-route-controller", controllerURI, x509.ExtKeyUsageClientAuth, 4)
	unknown := effectTestCertificate(t, directory, ca, caKey, "retired-route-unknown", "spiffe://installed.test/unconfigured", x509.ExtKeyUsageClientAuth, 5)
	for _, tc := range []struct {
		name       string
		controller *retiredRouteController
	}{
		{name: "reader only"},
		{name: "reader and collector", controller: &retiredRouteController{ID: "controller-a", PeerURI: controllerURI}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener := effectTestListener(t)
			profile := retiredRouteOwnerConfiguration{
				Timeout: Duration(2 * time.Second), ReaderPeerURI: readerURI, Controller: tc.controller,
				Listener: ControllerListener{Address: listener.Addr().String(), ClientCAFile: ca,
					CertificateFile: server.CertificateFile, KeyFile: server.KeyFile},
			}
			httpServer, err := profile.openListener()
			if err != nil {
				t.Fatal(err)
			}
			httpServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			effectTestServe(t, httpServer, listener)
			for _, peer := range []struct {
				name     string
				material MTLS
				allowed  bool
			}{
				{"Iori", reader, true},
				{"controller", controller, tc.controller != nil},
				{"another verified client", unknown, false},
				{"without client certificate", MTLS{CAFile: ca}, false},
			} {
				t.Run(peer.name, func(t *testing.T) {
					trust := &tls.Config{MinVersion: tls.VersionTLS12}
					if peer.material.CertificateFile != "" {
						trust, err = peer.material.Load()
					} else {
						trust.RootCAs, err = LoadRoots(ca)
					}
					if err != nil {
						t.Fatal(err)
					}
					transport := &http.Transport{TLSClientConfig: trust}
					defer transport.CloseIdleConnections()
					client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
					response, err := client.Get("https://" + listener.Addr().String())
					if err != nil {
						if peer.allowed {
							t.Fatal(err)
						}
						return
					}
					defer response.Body.Close()
					if !peer.allowed || response.StatusCode != http.StatusNoContent {
						t.Fatalf("unexpected HTTP response from mTLS listener: %d", response.StatusCode)
					}
				})
			}
		})
	}
}

func TestRetiredRouteOwnerRejectsOverlappingClientIdentity(t *testing.T) {
	const readerURI = "spiffe://installed.test/iori/retired-route"
	profile := retiredRouteOwnerConfiguration{
		ReaderPeerURI: readerURI, Controller: &retiredRouteController{ID: "controller-a", PeerURI: readerURI},
	}
	if _, err := profile.openListener(); err == nil || err.Error() != "retired route owner requires distinct pinned reader and controller SPIFFE identities" {
		t.Fatalf("expected rejection of overlapping peer identities, got %v", err)
	}
}
