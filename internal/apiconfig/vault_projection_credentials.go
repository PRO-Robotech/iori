// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"

	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type openBaoProjectionCertificateAuth struct {
	AuthMount        string                           `json:"authMount"`
	ServerSPKISHA256 string                           `json:"serverSpkiSha256"`
	Metadata         openBaoProjectionCertificateRole `json:"metadata"`
	ProfileRead      openBaoProjectionCertificateRole `json:"profileRead"`
}

type openBaoProjectionCertificateRole struct {
	Role                 string `json:"role"`
	Policy               string `json:"policy"`
	EntityID             string `json:"entityId"`
	CertificateFile      string `json:"certificateFile"`
	KeyFile              string `json:"keyFile"`
	certificatePEMSHA256 string
}

func (v projectionOwnerVault) nativeCredentialFiles() []string {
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
	metadata, err := p.Metadata.load()
	if err != nil {
		return nil, err
	}
	profileRead, err := p.ProfileRead.load()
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
	for _, owner := range []*ReadOwner{c.Runtime, c.DatabaseOwner} {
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

func (p openBaoProjectionCertificateRole) load() (vaultprojection.OpenBaoCertificateRole, error) {
	var cert tls.Certificate
	var err error
	if p.certificatePEMSHA256 == "" {
		cert, err = loadKeyPair(p.CertificateFile, p.KeyFile)
	} else {
		cert, err = p.loadPinnedPEM()
	}
	if err != nil || cert.Leaf == nil {
		return vaultprojection.OpenBaoCertificateRole{}, errors.New("cannot load the Vault projection OpenBao certificate identity")
	}
	return vaultprojection.OpenBaoCertificateRole{Role: p.Role, Policy: p.Policy, EntityID: p.EntityID, Certificate: cert}, nil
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
