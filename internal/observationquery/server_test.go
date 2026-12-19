// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationquery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQueryTLSRequiresExactReaderAndReloadsCertificates(t *testing.T) {
	material := newTLSMaterial(t)
	transport := localBackend(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("path outside the read contract reached the backend")
		w.WriteHeader(http.StatusInternalServerError)
	})
	proxy := startProxy(t, registryReader(t), transport, material.config())

	wrong := newTestCertificate(t, 4, &material.clientCA, x509.ExtKeyUsageClientAuth, callerURI+"/other")
	multiple := newTestCertificate(t, 5, &material.clientCA, x509.ExtKeyUsageClientAuth, callerURI, callerURI+"/other")
	uppercase := newTestCertificate(t, 6, &material.clientCA, x509.ExtKeyUsageClientAuth, strings.Replace(callerURI, "spiffe", "SPIFFE", 1))
	otherCA := newTestCertificate(t, 7, nil, 0)
	untrusted := newTestCertificate(t, 8, &otherCA, x509.ExtKeyUsageClientAuth, callerURI)
	legacyTLS := material.credentials(material.client)
	legacyTLS.MinVersion, legacyTLS.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	for _, test := range []struct {
		name        string
		credentials *tls.Config
	}{
		{"anonymous", &tls.Config{RootCAs: material.credentials(material.client).RootCAs}},
		{"wrong URI", material.credentials(wrong)},
		{"multiple URIs", material.credentials(multiple)},
		{"nonexact encoded URI", material.credentials(uppercase)},
		{"foreign CA", material.credentials(untrusted)},
		{"TLS below 1.2", legacyTLS},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkHandshake(t, proxy, test.credentials, 0)
		})
	}
	tls12 := material.credentials(material.client)
	tls12.MaxVersion = tls.VersionTLS12
	checkHandshake(t, proxy, tls12, 2)

	// Connection setup must reopen both projected files, and it must verify
	// against the new trust bundle even when the prior client has cached state.
	oldCredentials := material.credentials(material.client)
	oldCredentials.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	checkHandshake(t, proxy, oldCredentials, 2)
	replacement := newTestCertificate(t, 9, &material.serverCA, x509.ExtKeyUsageServerAuth)
	writeFile(t, material.certFile, replacement.certPEM)
	writeFile(t, material.keyFile, replacement.keyPEM)
	checkHandshake(t, proxy, oldCredentials, 9)
	writeFile(t, material.caFile, otherCA.certPEM)
	checkHandshake(t, proxy, oldCredentials, 0)
	checkHandshake(t, proxy, material.credentials(untrusted), 9)
	writeFile(t, material.caFile, []byte("unreadable trust bundle"))
	checkHandshake(t, proxy, material.credentials(untrusted), 0)
}

func checkHandshake(t *testing.T, proxy string, config *tls.Config, wantSerial int64) {
	t.Helper()
	client := rawClient(t, config)
	response, err := client.Do(proxyRequest(t, proxy+"/outside-contract", nil))
	if response != nil {
		response.Body.Close()
	}
	if wantSerial == 0 {
		if err == nil {
			t.Fatal("unauthorized TLS handshake succeeded")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNotFound || response.TLS.DidResume ||
		response.TLS.PeerCertificates[0].SerialNumber.Int64() != wantSerial {
		t.Fatalf("unexpected authorized response or TLS state: status=%d serial=%v resumed=%v",
			response.StatusCode, response.TLS.PeerCertificates[0].SerialNumber, response.TLS.DidResume)
	}
}

func rawClient(t *testing.T, config *tls.Config) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type tlsMaterial struct {
	serverCA, clientCA, client testCertificate
	certFile, keyFile, caFile  string
}

func newTLSMaterial(t *testing.T) tlsMaterial {
	t.Helper()
	directory := t.TempDir()
	m := tlsMaterial{
		serverCA: newTestCertificate(t, 1, nil, 0),
		clientCA: newTestCertificate(t, 10, nil, 0),
		certFile: filepath.Join(directory, "tls.crt"), keyFile: filepath.Join(directory, "tls.key"),
		caFile: filepath.Join(directory, "ca.crt"),
	}
	server := newTestCertificate(t, 2, &m.serverCA, x509.ExtKeyUsageServerAuth)
	m.client = newTestCertificate(t, 3, &m.clientCA, x509.ExtKeyUsageClientAuth, callerURI)
	writeFile(t, m.certFile, server.certPEM)
	writeFile(t, m.keyFile, server.keyPEM)
	writeFile(t, m.caFile, m.clientCA.certPEM)
	return m
}

func (m tlsMaterial) config() *tls.Config {
	return readerTLS(m.certFile, m.keyFile, m.caFile)
}

func (m tlsMaterial) credentials(client testCertificate) *tls.Config {
	cas := x509.NewCertPool()
	cas.AddCert(m.serverCA.pair.Leaf)
	return &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: cas, Certificates: []tls.Certificate{client.pair},
	}
}

type testCertificate struct {
	pair            tls.Certificate
	certPEM, keyPEM []byte
}

func newTestCertificate(t *testing.T, serial int64, ca *testCertificate, usage x509.ExtKeyUsage, uris ...string) testCertificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := template, key
	if ca == nil {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		parent, signer = ca.pair.Leaf, ca.pair.PrivateKey.(ed25519.PrivateKey)
		template.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	if len(uris) > 0 {
		// Encode the SAN directly so mixed-case input is preserved in the test.
		names := make([]asn1.RawValue, 0, len(uris))
		for _, uri := range uris {
			names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)})
		}
		encoded, err := asn1.Marshal(names)
		if err != nil {
			t.Fatal(err)
		}
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: encoded})
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	// Avoid relying on the GODEBUG x509keypairleaf setting.
	pair.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCertificate{pair: pair, certPEM: certPEM, keyPEM: keyPEM}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
