// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type openBaoProjectionCertificateAuth struct {
	AuthMount        string                           `json:"authMount"`
	ServerSPKISHA256 string                           `json:"serverSpkiSha256"`
	IssuerCAFile     *string                          `json:"issuerCAFile,omitempty"`
	Metadata         openBaoProjectionCertificateRole `json:"metadata"`
	ProfileRead      openBaoProjectionCertificateRole `json:"profileRead"`

	readbackVersion int
}

type openBaoProjectionCertificateRole struct {
	Role                  string `json:"role"`
	Policy                string `json:"policy"`
	EntityID              string `json:"entityId"`
	CertificateFile       string `json:"certificateFile"`
	KeyFile               string `json:"keyFile"`
	certificatePEMSHA256  string
	certificateSPKISHA256 string
}

func (v projectionOwnerVault) nativeCredentialFiles() []string {
	if p := v.OpenBaoKubernetesAuth; p != nil {
		return []string{p.MetadataTokenFile, p.ProfileTokenFile}
	}
	if p := v.OpenBaoCertificateAuth; p != nil {
		return []string{p.Metadata.KeyFile, p.ProfileRead.KeyFile}
	}
	return []string{v.MetadataTokenFile, v.ProfileReadTokenFile}
}

func (c vaultProjectionOwnerConfig) loadOpenBaoProjectionCertificateAuth() (*vaultprojection.OpenBaoCertificateAuth, error) {
	p := c.Vault.OpenBaoCertificateAuth
	if c.Vault.OpenBao == nil || c.Vault.MetadataTokenFile != "" || c.Vault.ProfileReadTokenFile != "" ||
		p.Metadata.KeyFile == p.ProfileRead.KeyFile {
		return nil, errors.New("Vault projection certificate authentication requires OpenBao and separate private keys")
	}
	pin, err := ownerFingerprint(p.ServerSPKISHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return nil, errors.New("Vault projection certificate authentication requires an exact OpenBao SPKI pin")
	}
	var issuer *x509.CertPool
	if (p.readbackVersion == 2) != (p.IssuerCAFile != nil) {
		return nil, errors.New("OpenBao projection requires a trusted issuerCAFile exactly for a v2 readback")
	}
	if p.IssuerCAFile != nil {
		issuer, err = loadOpenBaoProjectionIssuer(*p.IssuerCAFile)
		if err != nil {
			return nil, err
		}
	}
	metadata, err := p.Metadata.load(issuer)
	if err != nil {
		return nil, err
	}
	profileRead, err := p.ProfileRead.load(issuer)
	if err != nil {
		return nil, err
	}
	if c.Vault.OpenBaoReadbackFile != "" &&
		(sha256.Sum256(metadata.Certificate.Leaf.RawSubjectPublicKeyInfo) == pin ||
			sha256.Sum256(profileRead.Certificate.Leaf.RawSubjectPublicKeyInfo) == pin) {
		return nil, errors.New("OpenBao serving and projection certificate keys must differ")
	}
	for _, peer := range c.projectionAuthorityTLS() {
		if peer == (MTLS{}) {
			continue
		}
		cert, err := loadKeyPair(peer.CertificateFile, peer.KeyFile)
		if err != nil || cert.Leaf == nil {
			return nil, errors.New("cannot load Vault projection authority identity")
		}
		if bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo, metadata.Certificate.Leaf.RawSubjectPublicKeyInfo) ||
			bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo, profileRead.Certificate.Leaf.RawSubjectPublicKeyInfo) {
			return nil, errors.New("Vault projection OpenBao credentials require keys separate from its authority connections")
		}
	}
	return &vaultprojection.OpenBaoCertificateAuth{AuthMount: p.AuthMount, ServerSPKISHA256: pin, Metadata: metadata, ProfileRead: profileRead}, nil
}

func (c vaultProjectionOwnerConfig) projectionAuthorityTLS() []MTLS {
	peers := []MTLS{c.WAL.Owner.TLS, c.Authority.TLS}
	for _, owner := range []*ReadOwner{c.Runtime, c.DatabaseOwner, c.DatabasePreparationOwner} {
		if owner != nil {
			peers = append(peers, owner.TLS)
		}
	}
	if p := c.Proof; p != nil {
		peers = append(peers, MTLS{CertificateFile: p.Listen.CertificateFile, KeyFile: p.Listen.KeyFile})
		if s := p.ScopedObservation; s != nil {
			peers = append(peers, s.Coordinator.TLS, s.Plan.TLS, s.Profile.TLS, s.Effect.TLS)
		}
		if m := p.ProjectionMetadata; m != nil {
			peers = append(peers, m.Coordinator.TLS, m.Plan.TLS)
		}
	}
	for _, w := range c.Workloads {
		peers = append(peers, w.PlanOwner.TLS)
		if d := w.Deployment; d != nil {
			peers = append(peers, d.Controller.Connection.TLS, d.ProfileOwner.TLS, d.FenceOwner.TLS)
		}
		if j := w.Job; j != nil {
			peers = append(peers, j.ActiveOwner.TLS)
		}
	}
	return peers
}

func (p *openBaoProjectionCertificateRole) bindReadback(version int, entity, pin string) {
	p.EntityID = entity
	if version == 2 {
		p.certificateSPKISHA256 = pin
	} else {
		p.certificatePEMSHA256 = pin
	}
}

func loadOpenBaoProjectionIssuer(path string) (*x509.CertPool, error) {
	invalid := errors.New("OpenBao projection issuerCAFile requires one trusted PEM CA certificate")
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return nil, invalid
	}
	start := []byte("-----BEGIN CERTIFICATE-----")
	data := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(data, start) || bytes.Count(data, start) != 1 {
		return nil, invalid
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, nil
}

func (p openBaoProjectionCertificateRole) load(issuer *x509.CertPool) (vaultprojection.OpenBaoCertificateRole, error) {
	invalid := errors.New("cannot load the Vault projection OpenBao certificate identity")
	if (issuer != nil) != (p.certificateSPKISHA256 != "") || (issuer != nil && p.certificatePEMSHA256 != "") {
		return vaultprojection.OpenBaoCertificateRole{}, invalid
	}
	var cert tls.Certificate
	var err error
	if p.certificatePEMSHA256 == "" {
		cert, err = loadKeyPair(p.CertificateFile, p.KeyFile)
	} else {
		cert, err = p.loadPinnedPEM()
	}
	if err != nil || cert.Leaf == nil {
		return vaultprojection.OpenBaoCertificateRole{}, invalid
	}
	if issuer != nil && !p.matchesPinnedSPKI(cert, issuer) {
		return vaultprojection.OpenBaoCertificateRole{}, invalid
	}
	return vaultprojection.OpenBaoCertificateRole{Role: p.Role, Policy: p.Policy, EntityID: p.EntityID, Certificate: cert}, nil
}

func (p openBaoProjectionCertificateRole) matchesPinnedSPKI(cert tls.Certificate, issuer *x509.CertPool) bool {
	leaf := cert.Leaf
	pin, err := ownerFingerprint(p.certificateSPKISHA256)
	if err != nil || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != pin || leaf.Subject.CommonName != p.Role ||
		leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(der)
		if err != nil || !intermediate.IsCA {
			return false
		}
		intermediates.AddCert(intermediate)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: issuer, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err == nil
}

func (p openBaoProjectionCertificateRole) loadPinnedPEM() (tls.Certificate, error) {
	public, err := readMaterial(p.CertificateFile, maxCertificateSize, false)
	if err != nil {
		return tls.Certificate{}, err
	}
	digest := sha256.Sum256(bytes.TrimSpace(public))
	if hex.EncodeToString(digest[:]) != p.certificatePEMSHA256 {
		return tls.Certificate{}, errors.New("certificate differs from the installed OpenBao readback")
	}
	private, err := readMaterial(p.KeyFile, maxPrivateKeySize, true)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(private)
	return tls.X509KeyPair(public, private)
}
