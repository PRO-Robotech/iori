//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestJobInstallationPlanServerRenewal(t *testing.T) {
	dir := protectedFixtureDir(t)
	caPath, caKey := writeTLSFiles(t, dir)
	origin, err := url.Parse(installationProxyPolicyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	files := effectTestCertificate(t, dir, caPath, caKey, "proof", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 671, origin.Hostname())
	other := effectTestCertificate(t, dir, caPath, caKey, "other", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 672, origin.Hostname())
	client := orderAdmissionTestClientPair(t, dir, caPath, caKey, "observer", installationControllerProxyURI, 673)
	roots, err := LoadRoots(caPath)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := tls.LoadX509KeyPair(caPath, caKey)
	if err != nil {
		t.Fatal(err)
	}
	start, err := tls.LoadX509KeyPair(files.CertificateFile, files.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	projected := protectedFixtureDir(t)
	for _, name := range []string{"client.crt", "client.key", "server-ca.crt"} {
		link(t, "..data/"+name, filepath.Join(projected, name))
	}
	project := observationProjectTLS(projected)
	pair := observationTLSFiles{cert: read(files.CertificateFile), key: read(files.KeyFile), roots: read(caPath)}
	project(t, pair)
	l := effectTestListener(t)
	listen := ControllerListener{Address: l.Addr().String(), CertificateFile: filepath.Join(projected, "client.crt"), KeyFile: filepath.Join(projected, "client.key"), ClientCAFile: caPath}
	server, err := ownerListener(listen, "plan proof", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	if err := refreshJobPlanServer(server.TLSConfig, listen); err != nil {
		t.Fatal(err)
	}
	if len(server.TLSConfig.Certificates) != 0 || !server.TLSConfig.SessionTicketsDisabled || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("unexpected static fallback, session resumption or client policy")
	}
	server.Handler = http.NotFoundHandler()
	effectTestServe(t, server, l)
	check := func(want int64) {
		t.Helper()
		// An IP literal exercises Go's no-SNI path.
		conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{client}, MinVersion: tls.VersionTLS13,
		})
		if err != nil {
			if want != 0 {
				t.Fatal(err)
			}
			return
		}
		defer conn.Close()
		if want == 0 || conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != want {
			t.Fatalf("unexpected server leaf, want serial %d", want)
		}
	}
	renew := func(serial int64, uri, dns string) observationTLSFiles {
		t.Helper()
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		next := *start.Leaf
		next.SerialNumber, next.URIs, next.DNSNames = big.NewInt(serial), []*url.URL{u}, []string{dns}
		der, err := x509.CreateCertificate(rand.Reader, &next, issuer.Leaf, next.PublicKey, issuer.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return observationTLSFiles{cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: pair.key, roots: pair.roots}
	}
	check(671)
	valid := renew(674, installationProxyServerURI, origin.Hostname())
	project(t, valid)
	check(674)
	for _, invalid := range []observationTLSFiles{
		renew(675, installationControllerProxyURI, origin.Hostname()),
		renew(676, installationProxyServerURI, "other.example"),
		{cert: read(other.CertificateFile), key: read(other.KeyFile), roots: pair.roots},
		{cert: pair.cert, key: read(other.KeyFile), roots: pair.roots},
	} {
		project(t, invalid)
		check(0)
	}
	project(t, valid)
	check(674)
}
