// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package envwithdrawal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"path/filepath"
	"regexp"
	"time"
)

const (
	permitSignerRole  = "iori-environment-withdrawal-permit"
	receiptSignerRole = "kaname-environment-withdrawal-receipt"
)

var registrationClientID = regexp.MustCompile(`^oic-[0-9a-hjkmnp-tv-z]{17}$`)

// InstalledAuthority uses the installation's dedicated certificate role and
// the OAuth client ID from its sealed registration enrollment.
type InstalledAuthority struct {
	certificate string
	key         string
	issuer      string
	clientID    string
	read        func(string, bool) ([]byte, error)
}

func NewInstalledAuthority(certificate, key, issuer, clientID string, read func(string, bool) ([]byte, error)) (*InstalledAuthority, error) {
	if !filepath.IsAbs(certificate) || !filepath.IsAbs(key) || !filepath.IsAbs(issuer) ||
		!registrationClientID.MatchString(clientID) || read == nil {
		return nil, ErrInvalid
	}
	profile := &InstalledAuthority{certificate: certificate, key: key, issuer: issuer, clientID: clientID, read: read}
	private, _, err := profile.signer(time.Now())
	if err != nil {
		return nil, err
	}
	clear(private)
	return profile, nil
}

func (p *InstalledAuthority) SignPermit(target Target, now time.Time) (string, error) {
	key, leaf, err := p.signer(now)
	if err != nil {
		return "", err
	}
	defer clear(key)
	return sign(key, Intent, target, time.Time{}, now, base64.RawURLEncoding.EncodeToString(leaf.Raw), p.clientID)
}

func (p *InstalledAuthority) VerifyReceipt(raw string, now time.Time) (Proof, error) {
	claim, wire, ok := decode(Receipt, raw, now)
	if !ok || claim.RegistrationClient != p.clientID {
		return Proof{}, ErrInvalid
	}
	der, err := base64.RawURLEncoding.Strict().DecodeString(claim.Certificate)
	if err != nil || base64.RawURLEncoding.EncodeToString(der) != claim.Certificate {
		return Proof{}, ErrInvalid
	}
	leaf, err := p.authorizedLeaf(der, receiptSignerRole, now)
	if err != nil || !validSignature(leaf.PublicKey.(ed25519.PublicKey), wire) {
		return Proof{}, ErrInvalid
	}
	return claim.proof(), nil
}

func (p *InstalledAuthority) signer(now time.Time) (ed25519.PrivateKey, *x509.Certificate, error) {
	certPEM, err := p.read(p.certificate, false)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	keyPEM, err := p.read(p.key, true)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, nil, ErrInvalid
	}
	key, ok := pair.PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, ErrInvalid
	}
	leaf, err := p.authorizedLeaf(pair.Certificate[0], permitSignerRole, now)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, leaf, nil
}

func (p *InstalledAuthority) authorizedLeaf(der []byte, role string, now time.Time) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.Subject.CommonName != role ||
		leaf.PublicKeyAlgorithm != x509.Ed25519 || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage)+len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
		return nil, ErrInvalid
	}
	pemData, err := p.read(p.issuer, false)
	if err != nil {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(pemData)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!bytes.Equal(issuer.RawSubject, leaf.RawIssuer) {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, ErrInvalid
	}
	return leaf, nil
}
