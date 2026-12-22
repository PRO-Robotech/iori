// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"slices"
	"strings"
	"time"
)

const (
	cnpgReplicationRole     = "streaming_replica"
	openBaoCNPGIssuerPrefix = "Iori Kind "
)

// KindCNPGCertificatePins binds the Kind CNPG SQL listeners and the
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
	serverChain, replicationChain := readCNPGCertificateChain(serverPEM), readCNPGCertificateChain(replicationPEM)
	if len(serverChain) == 0 || len(serverChain) != len(replicationChain) {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}
	server, replication := serverChain[0], replicationChain[0]
	if !validCNPGLeaf(server) || !validCNPGLeaf(replication) || server.SerialNumber.Cmp(replication.SerialNumber) == 0 {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}

	serverCA := cnpgLeafAnchor(server, x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSName: cluster + "-rw." + namespace + ".svc",
	})
	replicationCA := cnpgLeafAnchor(replication, x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if serverCA == nil || replicationCA == nil || !serverCA.Equal(replicationCA) ||
		server.VerifyHostname(cluster+"-ro."+namespace+".svc") != nil {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}

	var issuerDN string
	if len(serverChain) == 1 {
		issuerDN = "/OU=" + namespace + "/CN=" + cluster
		if !validStockCNPGLeaf(server, namespace, cluster, cluster+"-rw") ||
			!validStockCNPGLeaf(replication, namespace, cluster, cnpgReplicationRole) {
			return KindCNPGCertificatePins{}, errInvalidConfig
		}
	} else {
		if !validOpenBaoCNPGChains(serverChain, replicationChain, serverCA, namespace, cluster, now) {
			return KindCNPGCertificatePins{}, errInvalidConfig
		}
		issuerDN = "/CN=" + openBaoCNPGIssuerName(cluster)
	}
	if len(issuerDN) >= 63 {
		return KindCNPGCertificatePins{}, errInvalidConfig
	}

	return KindCNPGCertificatePins{
		ServerSHA256: sha256.Sum256(server.Raw),
		ReplicationClient: ReplicationClient{
			Role: cnpgReplicationRole, SubjectDN: "/CN=" + replication.Subject.CommonName,
			IssuerDN: issuerDN, Serial: replication.SerialNumber.String(),
		},
	}, nil
}

// ValidForCNPG binds the enrolled replication DN to the CNPG role and topology.
// The observer and genesis verifier still require exact equality to their pins.
func (i ReplicationClient) ValidForCNPG(topology CNPGTopology) bool {
	if !i.valid() || i.Role != cnpgReplicationRole {
		return false
	}
	if strings.HasPrefix(i.IssuerDN, "/CN="+openBaoCNPGIssuerPrefix) {
		cluster := topology.ClusterName
		return openBaoCNPGInstallation(topology.Namespace, cluster) &&
			i.IssuerDN == "/CN="+openBaoCNPGIssuerName(cluster) &&
			i.SubjectDN == "/CN="+openBaoCNPGReplicationCN(cluster)
	}
	// An externally enrolled CNPG cluster may map a custom certificate
	// subject to the same SQL role. Its issuer, subject and serial are pinned
	// by the enrollment and compared in full with the live sender session.
	return true
}

func openBaoCNPGInstallation(namespace, cluster string) bool {
	return namespace == "prt-iori" && cluster == "iori-postgres" || namespace == "prt-kaname" && cluster == "kaname-postgres"
}

func openBaoCNPGIssuerName(cluster string) string {
	return openBaoCNPGIssuerPrefix + cluster + " CA"
}

func openBaoCNPGReplicationCN(cluster string) string {
	return cluster + "-replication"
}

func readCNPGCertificateChain(raw []byte) []*x509.Certificate {
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(raw); len(rest) != 0; {
		if len(chain) == 2 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN")) != 1 {
			return nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil
		}
		chain = append(chain, cert)
		rest = bytes.TrimSpace(next)
	}
	return chain
}

func validCNPGLeaf(cert *x509.Certificate) bool {
	return !cert.IsCA && cert.SerialNumber.Sign() > 0 && cert.SerialNumber.BitLen() <= 160
}

// The projected signed issuer never expands the database trust store.
func cnpgLeafAnchor(cert *x509.Certificate, options x509.VerifyOptions) *x509.Certificate {
	chains, err := cert.Verify(options)
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		return nil
	}
	return chains[0][1]
}

func validStockCNPGLeaf(cert *x509.Certificate, namespace, cluster, subject string) bool {
	// PostgreSQL uses OpenSSL's DN format, in the order encoded by CNPG.
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	orgUnit := asn1.ObjectIdentifier{2, 5, 4, 11}
	var issuer pkix.RDNSequence
	rest, err := asn1.Unmarshal(cert.RawIssuer, &issuer)
	return len(cert.Subject.Names) == 1 && cert.Subject.Names[0].Type.Equal(commonName) && cert.Subject.CommonName == subject &&
		err == nil && len(rest) == 0 && len(issuer) == 2 && len(issuer[0]) == 1 && len(issuer[1]) == 1 &&
		issuer[0][0].Type.Equal(orgUnit) && issuer[0][0].Value == namespace &&
		issuer[1][0].Type.Equal(commonName) && issuer[1][0].Value == cluster
}

func validOpenBaoCNPGChains(server, replication []*x509.Certificate, anchor *x509.Certificate, namespace, cluster string, now time.Time) bool {
	if !openBaoCNPGInstallation(namespace, cluster) {
		return false
	}
	issuerName := openBaoCNPGIssuerName(cluster)
	issuer := server[1]
	if !issuer.Equal(replication[1]) || !validOpenBaoCNPGCA(issuer, issuerName, now) ||
		!cnpgCertificateName(issuer.RawIssuer, "Iori Kind Root CA") ||
		len(issuer.AuthorityKeyId) == 0 || bytes.Equal(issuer.AuthorityKeyId, issuer.SubjectKeyId) ||
		!validOpenBaoCNPGCA(anchor, issuerName, now) || !bytes.Equal(anchor.RawIssuer, anchor.RawSubject) ||
		anchor.CheckSignatureFrom(anchor) != nil || !bytes.Equal(anchor.RawSubject, issuer.RawSubject) ||
		!bytes.Equal(anchor.SubjectKeyId, issuer.SubjectKeyId) ||
		!bytes.Equal(anchor.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) ||
		anchor.NotBefore.Before(issuer.NotBefore) || !anchor.NotAfter.Before(issuer.NotAfter) {
		return false
	}

	// cert-manager uses an empty subject for the server. The twelve exact
	// service names bind the server to this cluster and namespace.
	names := make([]string, 0, 12)
	for _, suffix := range []string{"-r", "-ro", "-rw"} {
		service := cluster + suffix
		qualified := service + "." + namespace
		names = append(names, service, qualified, qualified+".svc", qualified+".svc.cluster.local")
	}
	return validOpenBaoCNPGLeaf(server[0], "", issuer, x509.ExtKeyUsageServerAuth, names) &&
		validOpenBaoCNPGLeaf(replication[0], openBaoCNPGReplicationCN(cluster), issuer, x509.ExtKeyUsageClientAuth, nil)
}

func validOpenBaoCNPGCA(cert *x509.Certificate, commonName string, now time.Time) bool {
	return cnpgCertificateName(cert.RawSubject, commonName) && cnpgP256(cert) &&
		cert.IsCA && cert.BasicConstraintsValid && cert.MaxPathLenZero &&
		cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) == x509.KeyUsageCertSign|x509.KeyUsageCRLSign &&
		len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 && len(cert.UnhandledCriticalExtensions) == 0 &&
		len(cert.SubjectKeyId) != 0 && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) && cnpgDNSNames(cert, nil)
}

func validOpenBaoCNPGLeaf(cert *x509.Certificate, commonName string, issuer *x509.Certificate, usage x509.ExtKeyUsage, dnsNames []string) bool {
	return cnpgCertificateName(cert.RawSubject, commonName) && cnpgP256(cert) &&
		cert.KeyUsage == x509.KeyUsageDigitalSignature && slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{usage}) &&
		len(cert.UnknownExtKeyUsage) == 0 && !bytes.Equal(cert.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) &&
		bytes.Equal(cert.RawIssuer, issuer.RawSubject) && bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) &&
		cert.NotAfter.Sub(cert.NotBefore) <= 24*time.Hour+2*time.Minute && !cert.NotAfter.After(issuer.NotAfter) &&
		cnpgDNSNames(cert, dnsNames)
}

func cnpgCertificateName(subject []byte, commonName string) bool {
	expected, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	return err == nil && bytes.Equal(subject, expected)
}

func cnpgP256(cert *x509.Certificate) bool {
	public, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && public.Curve == elliptic.P256() && cert.SignatureAlgorithm == x509.ECDSAWithSHA256
}

func cnpgDNSNames(cert *x509.Certificate, expected []string) bool {
	sanID := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(sanID) {
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(extension.Value, &names)
			// x509 does not expose every GeneralName. Match the encoded
			// entry count as well as the parsed DNS names.
			if len(expected) == 0 || err != nil || len(rest) != 0 || len(names) != len(cert.DNSNames) {
				return false
			}
		}
	}
	names := slices.Clone(cert.DNSNames)
	slices.Sort(names)
	return slices.Equal(names, expected)
}
