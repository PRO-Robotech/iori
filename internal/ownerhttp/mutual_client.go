// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import "crypto/tls"

// MutualTLSClientConfig prepares one handshake with the installed client pair.
// After a successful handshake the caller must close the connection if the
// peer did not request the pair. The caller may supply a current trust check.
func MutualTLSClientConfig(base *tls.Config, allowed func() bool) (*tls.Config, func() bool, error) {
	if base == nil || base.InsecureSkipVerify || len(base.Certificates) != 1 || base.GetClientCertificate != nil ||
		len(base.Certificates[0].Certificate) == 0 || base.Certificates[0].PrivateKey == nil || base.ClientSessionCache != nil {
		return nil, nil, ErrInvalidConfig
	}
	config := base.Clone()
	client := &config.Certificates[0]
	requested := false
	config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if (allowed != nil && !allowed()) || info.SupportsCertificate(client) != nil {
			return nil, ErrUnavailable
		}
		requested = true
		return client, nil
	}
	return config, func() bool { return requested }, nil
}
