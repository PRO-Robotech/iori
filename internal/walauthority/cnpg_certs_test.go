// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestReadKindCNPGCertificatePins(t *testing.T) {
	const namespace, cluster = "prt-iori", "iori-postgres"
	now := time.Now()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{OrganizationalUnit: []string{namespace}, CommonName: cluster},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, name string, use x509.ExtKeyUsage, names ...string) ([]byte, [sha256.Size]byte) {
		t.Helper()
		client := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: names,
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{use},
		}
		der, err := x509.CreateCertificate(rand.Reader, client, ca, public, private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), sha256.Sum256(der)
	}
	server, fingerprint := issue(2, cluster+"-rw", x509.ExtKeyUsageServerAuth, cluster+"-rw."+namespace+".svc", cluster+"-ro."+namespace+".svc")
	replication, _ := issue(524288, "streaming_replica", x509.ExtKeyUsageClientAuth)
	expected := KindCNPGCertificatePins{
		ServerSHA256: fingerprint,
		ReplicationClient: ReplicationClient{
			Role: "streaming_replica", SubjectDN: "/CN=streaming_replica", IssuerDN: "/OU=prt-iori/CN=iori-postgres", Serial: "524288",
		},
	}
	pins, err := ReadKindCNPGCertificatePins(roots, server, replication, namespace, cluster, now)
	if pins != expected || err != nil {
		t.Fatalf("pins %v, error %v, expected %v", pins, err, expected)
	}

	unrelatedClient, _ := issue(3, "unrelated", x509.ExtKeyUsageClientAuth)
	wrongClientUsage, _ := issue(4, "streaming_replica", x509.ExtKeyUsageServerAuth)
	oneService, _ := issue(5, cluster+"-rw", x509.ExtKeyUsageServerAuth, cluster+"-rw."+namespace+".svc")
	for _, tc := range []struct {
		name        string
		roots       *x509.CertPool
		server      []byte
		replication []byte
		namespace   string
		now         time.Time
	}{
		{"empty CA pool", x509.NewCertPool(), server, replication, namespace, now},
		{"no standby SAN", roots, oneService, replication, namespace, now},
		{"unrelated replica identity", roots, server, unrelatedClient, namespace, now},
		{"wrong replica usage", roots, server, wrongClientUsage, namespace, now},
		{"unexpected namespace", roots, server, replication, "elsewhere", now},
		{"expired leaves", roots, server, replication, namespace, now.Add(2 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadKindCNPGCertificatePins(tc.roots, tc.server, tc.replication, tc.namespace, cluster, tc.now); err == nil {
				t.Fatal("accepted invalid Kind CNPG certificate pins")
			}
		})
	}
}
