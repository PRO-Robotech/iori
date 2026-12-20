// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type assignmentCNPGQualificationActivation struct {
	WriterTokenFile string `json:"writerTokenFile"`
	CAFile          string `json:"caFile"`
	CertificateFile string `json:"certificateFile"`
}

func (c *AssignmentDatabaseCNPG) activateQualification(ctx context.Context, reader *dborderbridge.CNPGQualificationProfileReader) error {
	activation := c.file.QualificationActivation
	if activation == nil {
		return dborderowner.ErrDenied
	}
	ca, err := readMaterial(activation.CAFile, maxCertificateSize, false)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	defer clear(ca)
	address := "iori-controller-native-create.prt-iori.svc"
	if err := verifyQualificationServingCertificate(activation.CertificateFile, address, ca); err != nil {
		return err
	}
	return reader.ActivateManagedCNPGQualification(ctx, effectTokenFile(activation.WriterTokenFile, true), c.file.WebhookName,
		dbordereffect.CNPGWriterGuardWebhookEndpoint{ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create", ServicePort: 443,
			CABundleSHA256: sha256.Sum256(ca)})
}

func verifyQualificationServingCertificate(path, dns string, authority []byte) error {
	chain, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	defer clear(chain)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority) {
		return dborderowner.ErrDenied
	}
	block, remainder := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return dborderowner.ErrDenied
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || len(bytes.TrimSpace(remainder)) > 0 && !intermediates.AppendCertsFromPEM(remainder) {
		return dborderowner.ErrDenied
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: dns, Roots: roots, Intermediates: intermediates, CurrentTime: time.Now()}); err != nil {
		return dborderowner.ErrDenied
	}
	return nil
}
