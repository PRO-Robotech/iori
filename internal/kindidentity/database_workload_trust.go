// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"
)

// DatabaseWorkloadServerTrust checks the peer on every TLS handshake. A
// renewed certificate for the same identity and key needs no leaf copy in the
// proxy. A replacement key requires a new verified enrollment.
func DatabaseWorkloadServerTrust(name, host, uri string, pin [sha256.Size]byte, issuerPEM, rootPEM string) (*x509.CertPool, error) {
	invalid := errors.New("database workload requires the enrolled server and its OpenBao issuer")
	if (name != "iori-controller-database-provider-server" && name != "d5-lease-server") || pin == ([sha256.Size]byte{}) {
		return nil, invalid
	}
	now := time.Now()
	root, err := kindRoot(rootPEM, now)
	if err != nil {
		return nil, invalid
	}
	for _, role := range kindPKIRoles {
		if role.name != name || !role.d5Pin || role.authority != "backend-servers" ||
			len(role.dns) != 1 || role.dns[0] != host || role.uri != uri {
			continue
		}
		issuer, err := kindIntermediate(root, issuerPEM, role.authority, now)
		if err != nil {
			return nil, invalid
		}
		pool := x509.NewCertPool()
		// The issuer is the only trust anchor. The constraint receives the
		// chain below this anchor, which must be exactly the serving leaf.
		pool.AddCertWithConstraint(issuer, func(chain []*x509.Certificate) error {
			if len(chain) != 1 || sha256.Sum256(chain[0].RawSubjectPublicKeyInfo) != pin ||
				verifiedParsedKindLeaf(chain[0], role, issuer, root, time.Now()) == nil {
				return invalid
			}
			return nil
		})
		return pool, nil
	}
	return nil, invalid
}
