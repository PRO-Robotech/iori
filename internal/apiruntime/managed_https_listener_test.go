// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/issuercontrol"
)

func TestManagedIssuerAndPublisherHaveSeparatePrivateAuthorities(t *testing.T) {
	a, _, repo := newManagedTestAuthority(t)
	newCA := func(name string) (*x509.Certificate, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ca, key
	}
	leaf := func(ca *x509.Certificate, key ed25519.PrivateKey, identity string) tls.Certificate {
		pub, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		uri, err := url.Parse(identity)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, URIs: []*url.URL{uri},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if identity == applicationpublish.AuthorityURI {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.DNSNames = []string{applicationpublish.AuthorityDNS}
		}
		raw, err := x509.CreateCertificate(rand.Reader, template, ca, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: cert}
	}
	serverCA, serverKey := newCA("servers")
	publisherCA, publisherKey := newCA("publisher")
	issuerCA, issuerKey := newCA("controllers")
	serve := leaf(serverCA, serverKey, applicationpublish.AuthorityURI)
	roots := x509.NewCertPool()
	roots.AddCert(publisherCA)
	server, err := applicationpublish.NewAuthorityServer(func() (tls.Certificate, error) { return serve, nil }, roots, &applicationpublish.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.mount(server, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCA.Raw})); err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS = server.TLSConfig
	endpoint.Config.ErrorLog = server.ErrorLog
	endpoint.StartTLS()
	defer endpoint.Close()
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(serverCA)
	issuer := leaf(issuerCA, issuerKey, issuercontrol.AssignmentIssuerURI)
	publisher := leaf(publisherCA, publisherKey, applicationpublish.PublisherClientURI)
	for _, tt := range []struct {
		name   string
		caller tls.Certificate
		path   string
		status int
	}{
		{"issuer pull", issuer, issuercontrol.AssignmentPullPath, http.StatusOK},
		{"publisher cannot pull", publisher, issuercontrol.AssignmentPullPath, http.StatusNotFound},
		{"issuer cannot claim", issuer, applicationpublish.AuthorityPath, http.StatusNotFound},
		{"publisher route", publisher, applicationpublish.AuthorityPath, http.StatusBadRequest},
		{"wrong issuer root", leaf(publisherCA, publisherKey, issuercontrol.AssignmentIssuerURI), issuercontrol.AssignmentPullPath, 0},
		{"wrong publisher root", leaf(issuerCA, issuerKey, applicationpublish.PublisherClientURI), applicationpublish.AuthorityPath, 0},
		{"controller cannot pull", leaf(issuerCA, issuerKey, "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller"), issuercontrol.AssignmentPullPath, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
				RootCAs: clientRoots, Certificates: []tls.Certificate{tt.caller}, MinVersion: tls.VersionTLS13, ServerName: applicationpublish.AuthorityDNS,
			}}}
			resp, err := client.Post(endpoint.URL+tt.path, "application/json", strings.NewReader("{}"))
			if err != nil {
				if tt.status == 0 && !strings.Contains(err.Error(), "timeout") {
					return
				}
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Fatalf("status %d, expected %d", resp.StatusCode, tt.status)
			}
		})
	}
	if repo.writes != 1 {
		t.Fatalf("admitted %d requests", repo.writes)
	}
}
