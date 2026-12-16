// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/x509"
	"errors"
	"time"
)

// OpenBaoServingCertificate validates the leaf and issuing CA of the ordinary
// Kind listener against the OpenBao platform root and the exact PKI role.
func OpenBaoServingCertificate(chain, issuerPEM, rootPEM []byte, now time.Time) (*x509.Certificate, error) {
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return nil, err
	}
	issuer, err := kindIntermediate(root, string(issuerPEM), "openbao-server", now)
	if err != nil {
		return nil, err
	}
	for _, role := range kindPKIRoles {
		if role.namespace == openBaoNamespace && role.name == "openbao-server" {
			if leaf := verifiedKindLeaf(chain, role, issuer, root, now); leaf != nil {
				return leaf, nil
			}
			break
		}
	}
	return nil, errors.New("invalid OpenBao serving certificate or issuer chain")
}
