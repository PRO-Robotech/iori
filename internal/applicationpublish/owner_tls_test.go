// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestImageImportAuthorityMutualTLS(t *testing.T) {
	serverCA := newImportTLSCA(t)
	publisherCA := newImportTLSCA(t)
	otherCA := newImportTLSCA(t)
	serverLeaf := serverCA.leaf(t, AuthorityURI, AuthorityDNS, x509.ExtKeyUsageServerAuth)
	publisherLeaf := publisherCA.leaf(t, PublisherClientURI, "", x509.ExtKeyUsageClientAuth)
	rotatedLeaf := publisherCA.leaf(t, PublisherClientURI, "", x509.ExtKeyUsageClientAuth)
	wrongURI := publisherCA.leaf(t, "spiffe://iori-kind.local/owners/other", "", x509.ExtKeyUsageClientAuth)
	wrongCA := otherCA.leaf(t, PublisherClientURI, "", x509.ExtKeyUsageClientAuth)
	wrongPurpose := publisherCA.leaf(t, PublisherClientURI, "", x509.ExtKeyUsageServerAuth)
	serve, err := NewAuthorityServer(func() (tls.Certificate, error) { return serverLeaf, nil },
		publisherCA.roots(), newImportQueueFixture(t).authority())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cert []tls.Certificate
		want bool
	}{
		{"publisher", []tls.Certificate{publisherLeaf}, true},
		{"rotated publisher", []tls.Certificate{rotatedLeaf}, true},
		{"no client", nil, false},
		{"wrong publisher URI", []tls.Certificate{wrongURI}, false},
		{"wrong publisher CA", []tls.Certificate{wrongCA}, false},
		{"wrong publisher certificate purpose", []tls.Certificate{wrongPurpose}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			deadline := time.Now().Add(3 * time.Second)
			_ = clientConn.SetDeadline(deadline)
			_ = serverConn.SetDeadline(deadline)
			client := tls.Client(clientConn, &tls.Config{
				ServerName: AuthorityDNS, RootCAs: serverCA.roots(), Certificates: tc.cert,
				MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			})
			server := tls.Server(serverConn, serve.TLSConfig)
			result := make(chan error, 1)
			go func() {
				result <- server.HandshakeContext(t.Context())
				_ = serverConn.Close()
			}()
			clientErr := client.HandshakeContext(t.Context())
			if clientErr == nil {
				// In TLS 1.3 the server may still be validating the client's leaf
				// after the client's handshake returned. Receive its closing alert.
				var b [1]byte
				_, _ = client.Read(b[:])
			}
			serverErr := <-result
			if failure, ok := serverErr.(net.Error); ok && failure.Timeout() {
				t.Fatal("TLS admission timed out")
			}
			if (serverErr == nil && clientErr == nil) != tc.want || !tc.want && serverErr == nil {
				t.Fatalf("unexpected TLS admission: server=%v client=%v", serverErr, clientErr)
			}
		})
	}
}

type importTLSCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newImportTLSCA(t *testing.T) importTLSCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	return importTLSCA{signImportCert(t, spec, spec, &key.PublicKey, key), key}
}

func (a importTLSCA) roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(a.cert)
	return roots
}

func (a importTLSCA) leaf(t *testing.T, uri, dns string, purpose x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uriSAN, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose}, URIs: []*url.URL{uriSAN},
	}
	if dns != "" {
		spec.DNSNames = []string{dns}
	}
	leaf := signImportCert(t, spec, a.cert, &key.PublicKey, a.key)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

func signImportCert(t *testing.T, spec, issuer *x509.Certificate, public *ecdsa.PublicKey, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, spec, issuer, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
