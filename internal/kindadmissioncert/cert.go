// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindadmissioncert

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"
	"time"
)

const admissionClientURI = "spiffe://iori-kind.local/kubernetes/kube-apiserver"

var admissionSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

type certificatePair struct {
	cert, key []byte
}

func (p certificatePair) validate(trust []byte, now time.Time) error {
	chain, err := decodeCertificates(p.cert)
	if err != nil {
		return errors.New("invalid admission client certificate bundle")
	}
	anchors, err := decodeCertificates(trust)
	if err != nil {
		return errors.New("invalid admission client trust bundle")
	}
	key, rest := decodeBlock(p.key)
	if key == nil {
		return errors.New("expected one PEM admission client private key")
	}
	defer clear(key.Bytes)
	if len(rest) != 0 || (key.Type != "PRIVATE KEY" && key.Type != "EC PRIVATE KEY" && key.Type != "RSA PRIVATE KEY") {
		return errors.New("expected one PEM admission client private key")
	}
	if _, err := tls.X509KeyPair(p.cert, p.key); err != nil {
		return errors.New("admission client certificate and key do not match")
	}
	leaf := chain[0]
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !admissionIdentity(leaf) {
		return errors.New("invalid admission client authentication identity")
	}
	roots := x509.NewCertPool()
	for _, anchor := range anchors {
		if !anchor.BasicConstraintsValid || !anchor.IsCA {
			return errors.New("invalid admission client trust CA")
		}
		roots.AddCert(anchor)
	}
	intermediates := x509.NewCertPool()
	for i, cert := range chain[1:] {
		if chain[i].CheckSignatureFrom(cert) != nil {
			return errors.New("invalid admission client certificate chain")
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return errors.New("admission client certificate chain is invalid or outside its validity period")
	}
	return nil
}

func admissionIdentity(cert *x509.Certificate) bool {
	if len(cert.URIs) != 1 || cert.URIs[0].String() != admissionClientURI {
		return false
	}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(admissionSAN) {
			// x509 exposes only supported GeneralName types. Inspect the complete
			// extension to exclude an additional SAN of any type.
			var names []asn1.RawValue
			trailing, err := asn1.Unmarshal(extension.Value, &names)
			return err == nil && len(trailing) == 0 && len(names) == 1 &&
				names[0].Class == asn1.ClassContextSpecific && names[0].Tag == 6 && !names[0].IsCompound &&
				string(names[0].Bytes) == admissionClientURI
		}
	}
	return false
}

func decodeCertificates(data []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for len(bytes.TrimSpace(data)) != 0 {
		block, rest := decodeBlock(data)
		if block == nil || block.Type != "CERTIFICATE" || len(chain) == 8 {
			return nil, errors.New("expected a PEM certificate bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid X.509 certificate")
		}
		chain = append(chain, cert)
		data = rest
	}
	if len(chain) == 0 {
		return nil, errors.New("empty X.509 certificate bundle")
	}
	return chain, nil
}

func decodeBlock(data []byte) (*pem.Block, []byte) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 {
		return nil, nil
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	if string(bytes.TrimSuffix(line, []byte("\r"))) != "-----BEGIN "+block.Type+"-----" ||
		bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
		clear(block.Bytes)
		return nil, nil
	}
	return block, bytes.TrimSpace(rest)
}
