// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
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
	openBaoClient, _ := issue(6, "iori-postgres-replication", x509.ExtKeyUsageClientAuth)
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
		{"OpenBao subject with stock issuer", roots, server, openBaoClient, namespace, now},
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

func TestReadOpenBaoKindCNPGCertificatePins(t *testing.T) {
	for _, tc := range []struct {
		namespace, cluster, otherCluster string
	}{
		{"prt-iori", "iori-postgres", "kaname-postgres"},
		{"prt-kaname", "kaname-postgres", "iori-postgres"},
	} {
		t.Run(tc.cluster, func(t *testing.T) {
			testReadOpenBaoKindCNPGCertificatePins(t, tc.namespace, tc.cluster, tc.otherCluster)
		})
	}
}

func testReadOpenBaoKindCNPGCertificatePins(t *testing.T, namespace, cluster, otherCluster string) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	rootKey := newCNPGCertificateKey(t)
	root := createCNPGCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Iori Kind Root CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootKey, rootKey)
	newCA := func(serial int64, name string, expiry time.Duration) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(expiry),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	caName := "Iori Kind " + cluster + " CA"
	replicationCN := cluster + "-replication"
	issuerKey := newCNPGCertificateKey(t)
	issuer := createCNPGCertificate(t, newCA(2, caName, 90*24*time.Hour), root, issuerKey, rootKey)
	anchor := createCNPGCertificate(t, newCA(3, caName, 89*24*time.Hour), nil, issuerKey, issuerKey)
	roots := x509.NewCertPool()
	roots.AddCert(anchor)

	leaf := func(serial int64, name string, usage x509.ExtKeyUsage, dnsNames []string, mutate func(*x509.Certificate),
		ca *x509.Certificate, key *ecdsa.PrivateKey,
	) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: dnsNames,
			NotBefore: now.Add(-time.Second), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		if mutate != nil {
			mutate(template)
		}
		return createCNPGCertificate(t, template, ca, newCNPGCertificateKey(t), key)
	}
	var serverDNS []string
	for _, service := range []string{cluster + "-rw", cluster + "-ro", cluster + "-r"} {
		dns := service + "." + namespace
		serverDNS = append(serverDNS, service, dns, dns+".svc", dns+".svc.cluster.local")
	}
	serverLeaf := leaf(10, "", x509.ExtKeyUsageServerAuth, serverDNS, nil, issuer, issuerKey)
	replicaLeaf := leaf(20, replicationCN, x509.ExtKeyUsageClientAuth, nil, nil, issuer, issuerKey)
	server := cnpgCertificatePEM(serverLeaf, issuer)
	replica := cnpgCertificatePEM(replicaLeaf, issuer)
	expected := KindCNPGCertificatePins{
		ServerSHA256: sha256.Sum256(serverLeaf.Raw),
		ReplicationClient: ReplicationClient{
			Role: "streaming_replica", SubjectDN: "/CN=" + replicationCN, IssuerDN: "/CN=" + caName, Serial: "20",
		},
	}
	if actual, err := ReadKindCNPGCertificatePins(roots, server, replica, namespace, cluster, now); err != nil || actual != expected {
		t.Fatalf("pins %+v, error %v, expected %+v", actual, err, expected)
	}

	foreignKey := newCNPGCertificateKey(t)
	foreignIssuer := createCNPGCertificate(t, newCA(4, caName, 90*24*time.Hour), root, foreignKey, rootKey)
	foreignAnchor := createCNPGCertificate(t, newCA(5, caName, 89*24*time.Hour), nil, foreignKey, foreignKey)
	foreignReplica := leaf(21, replicationCN, x509.ExtKeyUsageClientAuth, nil, nil, foreignIssuer, foreignKey)
	combinedRoots := roots.Clone()
	combinedRoots.AddCert(foreignAnchor)
	differentIssuerCertificate := createCNPGCertificate(t, newCA(6, caName, 90*24*time.Hour), root, issuerKey, rootKey)
	wrongSKITemplate := newCA(7, caName, 90*24*time.Hour)
	wrongSKITemplate.SubjectKeyId = []byte{9, 9, 9}
	wrongSKI := createCNPGCertificate(t, wrongSKITemplate, root, issuerKey, rootKey)
	wrongParent := *root
	wrongParent.RawSubject = nil
	wrongParent.Subject = pkix.Name{CommonName: "Independent Root CA"}
	foreignRoot := createCNPGCertificate(t, &wrongParent, nil, rootKey, rootKey)
	wrongIssuerDN := createCNPGCertificate(t, newCA(8, caName, 90*24*time.Hour), foreignRoot, issuerKey, rootKey)
	wrongAnchorPool := x509.NewCertPool()
	wrongAnchorPool.AddCert(issuer)
	platformRoots := x509.NewCertPool()
	platformRoots.AddCert(root)

	serverWithCN := leaf(11, cluster+"-rw", x509.ExtKeyUsageServerAuth, serverDNS, nil, issuer, issuerKey)
	serverWithExtraSAN := leaf(12, "", x509.ExtKeyUsageServerAuth, append(slices.Clone(serverDNS), "unbound.test"), nil, issuer, issuerKey)
	serverWithIP := leaf(13, "", x509.ExtKeyUsageServerAuth, serverDNS, func(cert *x509.Certificate) {
		cert.IPAddresses = []net.IP{net.IPv4(10, 0, 0, 1)}
	}, issuer, issuerKey)
	serverWithMissingSAN := leaf(14, "", x509.ExtKeyUsageServerAuth, serverDNS[:11], nil, issuer, issuerKey)
	replicaWithDualEKU := leaf(22, replicationCN, x509.ExtKeyUsageClientAuth, nil, func(cert *x509.Certificate) {
		cert.ExtKeyUsage = append(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
	}, issuer, issuerKey)
	replicaWithSAN := leaf(23, replicationCN, x509.ExtKeyUsageClientAuth, []string{"replica.test"}, nil, issuer, issuerKey)
	replicaWithObserverCN := leaf(24, "iori_wal_observer", x509.ExtKeyUsageClientAuth, nil, nil, issuer, issuerKey)
	replicaWithSameSerial := leaf(10, replicationCN, x509.ExtKeyUsageClientAuth, nil, nil, issuer, issuerKey)
	replicaWithStockCN := leaf(25, "streaming_replica", x509.ExtKeyUsageClientAuth, nil, nil, issuer, issuerKey)
	replicaWithOtherClusterCN := leaf(26, otherCluster+"-replication", x509.ExtKeyUsageClientAuth, nil, nil, issuer, issuerKey)
	replicaWithExtraSubject := leaf(27, replicationCN, x509.ExtKeyUsageClientAuth, nil, func(cert *x509.Certificate) {
		cert.Subject.OrganizationalUnit = []string{namespace}
	}, issuer, issuerKey)

	for _, tc := range []struct {
		name               string
		roots              *x509.CertPool
		server, replica    []byte
		namespace, cluster string
	}{
		{"wrong namespace", roots, server, replica, "foreign", cluster},
		{"wrong cluster", roots, server, replica, namespace, otherCluster},
		{"server common name", roots, cnpgCertificatePEM(serverWithCN, issuer), replica, namespace, cluster},
		{"extra server DNS", roots, cnpgCertificatePEM(serverWithExtraSAN, issuer), replica, namespace, cluster},
		{"extra server IP", roots, cnpgCertificatePEM(serverWithIP, issuer), replica, namespace, cluster},
		{"missing server DNS", roots, cnpgCertificatePEM(serverWithMissingSAN, issuer), replica, namespace, cluster},
		{"replica DNS", roots, server, cnpgCertificatePEM(replicaWithSAN, issuer), namespace, cluster},
		{"dual replica EKU", roots, server, cnpgCertificatePEM(replicaWithDualEKU, issuer), namespace, cluster},
		{"observer common name", roots, server, cnpgCertificatePEM(replicaWithObserverCN, issuer), namespace, cluster},
		{"stock replication common name", roots, server, cnpgCertificatePEM(replicaWithStockCN, issuer), namespace, cluster},
		{"other cluster replication common name", roots, server, cnpgCertificatePEM(replicaWithOtherClusterCN, issuer), namespace, cluster},
		{"extra replica subject attribute", roots, server, cnpgCertificatePEM(replicaWithExtraSubject, issuer), namespace, cluster},
		{"duplicate leaf serial", roots, server, cnpgCertificatePEM(replicaWithSameSerial, issuer), namespace, cluster},
		{"missing both issuers", roots, cnpgCertificatePEM(serverLeaf), cnpgCertificatePEM(replicaLeaf), namespace, cluster},
		{"only one issuer", roots, server, cnpgCertificatePEM(replicaLeaf), namespace, cluster},
		{"extra platform root", roots, cnpgCertificatePEM(serverLeaf, issuer, root), cnpgCertificatePEM(replicaLeaf, issuer, root), namespace, cluster},
		{"arbitrary PEM prefix", roots, append([]byte("prefix\n"), server...), replica, namespace, cluster},
		{"arbitrary text trailer", roots, server, bytes.Join([][]byte{replica, []byte("trailer")}, nil), namespace, cluster},
		{"different issuer certificate despite equal key", roots, server, cnpgCertificatePEM(replicaLeaf, differentIssuerCertificate), namespace, cluster},
		{"foreign certificate after valid leaf", roots, cnpgCertificatePEM(serverLeaf, foreignIssuer), cnpgCertificatePEM(replicaLeaf, foreignIssuer), namespace, cluster},
		{"mismatched authority SKI", roots, cnpgCertificatePEM(serverLeaf, wrongSKI), cnpgCertificatePEM(replicaLeaf, wrongSKI), namespace, cluster},
		{"mismatched root issuer DN", roots, cnpgCertificatePEM(serverLeaf, wrongIssuerDN), cnpgCertificatePEM(replicaLeaf, wrongIssuerDN), namespace, cluster},
		{"mixed CAs despite equal subject and trusted keys", combinedRoots, server, cnpgCertificatePEM(foreignReplica, foreignIssuer), namespace, cluster},
		{"alias supplied as issuer", roots, cnpgCertificatePEM(serverLeaf, anchor), cnpgCertificatePEM(replicaLeaf, anchor), namespace, cluster},
		{"signed issuer trusted instead of alias", wrongAnchorPool, server, replica, namespace, cluster},
		{"shared platform trust instead of alias", platformRoots, server, replica, namespace, cluster},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadKindCNPGCertificatePins(tc.roots, tc.server, tc.replica, tc.namespace, tc.cluster, now); err == nil {
				t.Fatal("accepted invalid OpenBao CNPG certificate projections")
			}
		})
	}
}

func newCNPGCertificateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func createCNPGCertificate(t *testing.T, template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func cnpgCertificatePEM(certs ...*x509.Certificate) []byte {
	var chain []byte
	for _, cert := range certs {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return chain
}
