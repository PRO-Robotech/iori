// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestControllerPeerUsesEncodedURISAN(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	const peer = "spiffe://example.test/controllers/one"
	for _, test := range []struct {
		name string
		uris []string
		want string
	}{
		{"SPIFFE URI", []string{peer}, peer},
		{"HTTPS URI", []string{"https://example.test/controllers/one"}, "https://example.test/controllers/one"},
		{"empty fragment", []string{peer + "#"}, ""},
		{"scheme case variant", []string{"SPIFFE://example.test/controllers/one"}, ""},
		{"URI query", []string{peer + "?param=value"}, ""},
		{"multiple URIs", []string{peer, peer + "-other"}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Set the encoded SAN directly so certificate creation preserves the
			// spelling being checked.
			names := []asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("example.test")},
			}
			for _, uri := range test.uris {
				names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)})
			}
			san, err := asn1.Marshal(names)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Minute),
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san},
				},
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := controllerPeer(cert, now)
			if got != test.want || ok != (test.want != "") {
				t.Fatalf("controllerPeer = %q, %v; want %q", got, ok, test.want)
			}
		})
	}
}
