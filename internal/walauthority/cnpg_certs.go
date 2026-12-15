// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"time"
)

// KindCNPGCertificatePins binds the stock Kind CNPG SQL listeners and the
// authenticated physical replication client to the installed certificates.
type KindCNPGCertificatePins struct {
	ServerSHA256      [sha256.Size]byte
	ReplicationClient ReplicationClient
}

// ReadKindCNPGCertificatePins validates two public certificate projections
// under the installed Kind CNPG CA. PostgreSQL verifies the same pins again
// on the live SQL and replication sessions.
func ReadKindCNPGCertificatePins(roots *x509.CertPool, serverPEM, replicationPEM []byte, namespace, cluster string,
	now time.Time,
) (KindCNPGCertificatePins, error) {
	if roots == nil || roots.Equal(x509.NewCertPool()) || now.IsZero() || !cnpgDNSLabel.MatchString(namespace) ||
		!cnpgDNSLabel.MatchString(cluster) || len(cluster) > 60 {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}
	issuerDN := "/OU=" + namespace + "/CN=" + cluster
	if len(issuerDN) >= 63 {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}
	server := readKindCNPGCertificate(serverPEM, namespace, cluster, cluster+"-rw")
	replication := readKindCNPGCertificate(replicationPEM, namespace, cluster, "streaming_replica")
	if server == nil || replication == nil || server.SerialNumber.Cmp(replication.SerialNumber) == 0 {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}
	serverTrust := x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, suffix := range []string{"-rw", "-ro"} {
		serverTrust.DNSName = cluster + suffix + "." + namespace + ".svc"
		if _, err := server.Verify(serverTrust); err != nil {
			return KindCNPGCertificatePins{}, errInvalidConfig
		}
	}
	if _, err := replication.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}
	return KindCNPGCertificatePins{
		ServerSHA256: sha256.Sum256(server.Raw),
		ReplicationClient: ReplicationClient{
			Role: "streaming_replica", SubjectDN: "/CN=streaming_replica", IssuerDN: issuerDN, Serial: replication.SerialNumber.String(),
		},
	}, nil
}

func readKindCNPGCertificate(raw []byte, namespace, cluster, subject string) *x509.Certificate {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.IsCA || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 160 {
		return nil
	}
	// PostgreSQL uses OpenSSL's DN format, in the order encoded by CNPG.
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	orgUnit := asn1.ObjectIdentifier{2, 5, 4, 11}
	var issuer pkix.RDNSequence
	rest, err = asn1.Unmarshal(cert.RawIssuer, &issuer)
	if len(cert.Subject.Names) != 1 || !cert.Subject.Names[0].Type.Equal(commonName) || cert.Subject.CommonName != subject ||
		err != nil || len(rest) != 0 || len(issuer) != 2 || len(issuer[0]) != 1 || len(issuer[1]) != 1 ||
		!issuer[0][0].Type.Equal(orgUnit) || issuer[0][0].Value != namespace ||
		!issuer[1][0].Type.Equal(commonName) || issuer[1][0].Value != cluster {
		return nil
	}
	return cert
}
