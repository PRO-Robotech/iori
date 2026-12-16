// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindzottrust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const (
	issuerName = "Iori Kind zot-server CA"
	rootName   = "Iori Kind Root CA"
)

func verifyTrust(issuerPEM, rootPEM []byte, now time.Time) ([]byte, error) {
	root, err := parseCA(rootPEM, rootName, 1, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignatureFrom(root) != nil {
		return nil, errors.New("invalid self-signed Kind root CA")
	}
	issuer, err := parseCA(issuerPEM, issuerName, 0, 90*24*time.Hour)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(issuer.AuthorityKeyId, root.SubjectKeyId) ||
		bytes.Equal(issuer.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) ||
		issuer.NotBefore.Before(root.NotBefore) || !issuer.NotAfter.Before(root.NotAfter) {
		return nil, errors.New("Zot CA does not match the Kind root CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := issuer.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("verify Zot CA against the Kind root CA: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}), nil
}

func parseCA(raw []byte, commonName string, pathLen int, ttl time.Duration) (*x509.Certificate, error) {
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	// Decode can skip invalid material before a valid block.
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) ||
		bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, fmt.Errorf("%s must contain exactly one public PEM certificate", commonName)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid %s encoding: %w", commonName, err)
	}
	subject, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	if err != nil {
		return nil, err
	}
	public, ok := cert.PublicKey.(*ecdsa.PublicKey)
	const usages = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	const clockSkew = 2 * time.Minute
	if !bytes.Equal(cert.RawSubject, subject) || !ok || public.Curve != elliptic.P256() ||
		cert.SignatureAlgorithm != x509.ECDSAWithSHA256 || !cert.BasicConstraintsValid || !cert.IsCA ||
		cert.MaxPathLen != pathLen || cert.MaxPathLenZero != (pathLen == 0) || cert.KeyUsage&usages != usages ||
		len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 ||
		len(cert.SubjectKeyId) == 0 || cert.NotAfter.Sub(cert.NotBefore) > ttl+clockSkew {
		return nil, fmt.Errorf("unexpected %s constraints", commonName)
	}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return nil, fmt.Errorf("unexpected %s subject alternative name", commonName)
		}
	}
	return cert, nil
}
