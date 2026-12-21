// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
)

func TestValidPublicCertificateBundle(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	header := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der, Headers: map[string]string{"Comment": "fixture"}})
	foreign := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("fixture")})
	malformed := []byte("-----BEGIN CERTIFICATE-----\ninvalid base64!\n-----END CERTIFICATE-----\n")
	invalidDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("fixture")})
	space := []byte(" \t\r\n")
	text := []byte("extraneous text\n")
	for _, tc := range []struct {
		name   string
		parts  [][]byte
		accept bool
	}{
		{"empty", nil, false},
		{"whitespace only", [][]byte{space}, false},
		{"single certificate", [][]byte{cert}, true},
		{"multiple certificates separated by whitespace", [][]byte{space, cert, space, cert, space}, true},
		{"leading text", [][]byte{text, cert}, false},
		{"interleaved text", [][]byte{cert, text, cert}, false},
		{"trailing text", [][]byte{cert, text}, false},
		{"foreign PEM block", [][]byte{cert, foreign, cert}, false},
		{"malformed PEM before a certificate", [][]byte{malformed, cert}, false},
		{"certificate with a PEM header", [][]byte{header}, false},
		{"invalid certificate DER", [][]byte{invalidDER}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidPublicCertificateBundle(bytes.Join(tc.parts, nil)); got != tc.accept {
				t.Fatalf("ValidPublicCertificateBundle = %t, want %t", got, tc.accept)
			}
		})
	}
}
