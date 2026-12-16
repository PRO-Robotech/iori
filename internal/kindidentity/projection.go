// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"time"
)

const certificateDir = "/var/run/iori/issued"

type ProjectionConfig struct {
	Version      int    `json:"version"`
	APIServiceIP string `json:"apiServiceIp"`
	Namespace    string `json:"namespace"`
}

type projectedFiles map[string][]byte

func (f projectedFiles) wipe() {
	for _, b := range f {
		clear(b)
	}
}

func readCertificate(dir, role string, now time.Time) (*x509.Certificate, error) {
	raw, err := readProjected(filepath.Join(dir, role+".crt"))
	if err != nil {
		return nil, fmt.Errorf("missing %s certificate", role)
	}
	block, rest := pem.Decode(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid %s certificate encoding", role)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return nil, fmt.Errorf("invalid or expired %s certificate", role)
	}
	return c, nil
}

type projectionSecret struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   configMetadata `json:"metadata"`
	Type       string         `json:"type"`
	Immutable  bool           `json:"immutable,omitempty"`
	Data       projectedFiles `json:"data,omitempty"`
}

// ProjectKeys is the read-only OpenBao bootstrap check. The Job gets only
// certificates, with no ServiceAccount token or private key material.
func ProjectKeys(ctx context.Context, cfg ProjectionConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(cfg.APIServiceIP)
	if err != nil || !usableAPIAddress(addr) || addr.String() != cfg.APIServiceIP ||
		cfg.Version != 1 || cfg.Namespace != "prt-openbao" {
		return errors.New("invalid OpenBao bootstrap certificate configuration")
	}
	return verifyBootstrapTLS(certificateDir, time.Now())
}

func verifyBootstrapTLS(dir string, now time.Time) error {
	ca, err := readCertificate(dir, "openbao-ca", now)
	if err != nil {
		return err
	}
	if !ca.IsCA || ca.Subject.CommonName != "openbao-ca" || ca.CheckSignatureFrom(ca) != nil ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("invalid OpenBao bootstrap authority")
	}
	server, err := readCertificate(dir, "openbao", now)
	if err != nil {
		return err
	}
	if server.IsCA || !slices.Contains(server.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		bytes.Equal(server.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
		return errors.New("invalid OpenBao bootstrap server certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"} {
		chains, err := server.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: now, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
			return errors.New("OpenBao listener certificate does not match the bootstrap authority and service names")
		}
	}
	return nil
}
