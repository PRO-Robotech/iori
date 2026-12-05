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

func TestRetiredRouteOwnerRejectsInvalidDatabaseModes(t *testing.T) {
	const profile = `{
		"version":1,"installationId":"test","targetId":"route-slot-a","timeout":"2s",
		"readerPeerUri":"spiffe://installed.test/iori/retired-route",
		"slot":{"accountId":"account-a","projectId":"project-a","applicationId":"iap-00000000000000001",
		"environmentId":"ien-00000000000000001","routeId":"route-a","routeVersion":"v1"},
		"database":{"dsnFile":"/material/postgres-dsn","caFile":"/material/postgres-ca.crt"}`
	const controller = `,"controller":{"id":"controller-a","peerUri":"spiffe://installed.test/controller/retired-route"}`
	for _, tc := range []struct {
		name   string
		fields string
		want   string
	}{
		{"controller requires capture database", controller, "retired route owner requires controller and captureDatabase together"},
		{"reader only rejects capture database", `,"captureDatabase":{"dsnFile":"/material/capture-postgres-dsn","caFile":"/material/postgres-ca.crt"}`,
			"retired route owner requires controller and captureDatabase together"},
		{"capture database requires separate DSN", controller + `,"captureDatabase":{"dsnFile":"/material/postgres-dsn","caFile":"/material/postgres-ca.crt"}`,
			"retired route owner requires separate database and captureDatabase DSN files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, protectedFixtureDir(t), "retired-route-owner.json", []byte(profile+tc.fields+`}`), 0600)
			server, closeLedger, err := OpenRetiredRouteOwner(t.Context(), path, false)
			if closeLedger != nil {
				defer closeLedger()
			}
			if err == nil || err.Error() != tc.want || server != nil || closeLedger != nil {
				t.Fatalf("expected startup rejection %q, got %v", tc.want, err)
			}
		})
	}
}
