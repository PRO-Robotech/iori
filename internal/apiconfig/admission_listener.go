// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"slices"
	"time"
)

func admissionListener(listen HTTPSListener, name string, timeout time.Duration) (*http.Server, error) {
	if !validListenerAddress(listen.Address) {
		return nil, fmt.Errorf("%s requires an explicit TCP address and port", name)
	}
	// При каждом новом соединении читаем текущую пару из проекции Secret.
	// Проекция читается из одного поколения. Невалидная пара отклоняется.
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := loadAdmissionKeyPair(listen.CertificateFile, listen.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load %s serving certificate: %w", name, err)
		}
		leaf := pair.Leaf
		now := time.Now()
		if leaf == nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return nil, fmt.Errorf("%s requires a current TLS serving leaf", name)
		}
		if (len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 0) &&
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return nil, fmt.Errorf("%s requires a certificate for TLS server authentication", name)
		}
		return &pair, nil
	}
	if _, err := certificate(nil); err != nil {
		return nil, err
	}
	return ownerHTTPServer(listen.Address, &tls.Config{
		MinVersion: tls.VersionTLS12, GetCertificate: certificate, SessionTicketsDisabled: true,
	}, timeout), nil
}
