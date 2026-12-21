// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestBaoDatabaseDataCertificateProfile(t *testing.T) {
	_, desired := databaseDataEnrollmentFixture("https://openbao.example")
	p := desired.Publication
	cert, err := BuildBaoDatabaseDataCertificate(p)
	entry := dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: p.Binding.SourceID, Enrollment: p.Enrollment}
	name, nameErr := BaoDatabaseDataCertificateName(entry)
	role, roleErr := dborderowner.OpenBaoDatabaseDataRoleName(p.Enrollment.Generation, p.Binding.SourceID)
	if err != nil || nameErr != nil || roleErr != nil || len(name) > 57 || !strings.HasPrefix(name, "tls-iori-database-") ||
		!strings.HasSuffix(name, "-client") || name != cert.Metadata.Name || name != cert.Spec.SecretName ||
		cert.Metadata.Namespace != "prt-iori" || cert.Spec.CommonName != role || cert.Spec.IssuerRef.Name != "bao-"+role ||
		cert.Spec.PrivateKey.Algorithm != "ECDSA" || cert.Spec.PrivateKey.Size != 256 || cert.Spec.PrivateKey.Encoding != "PKCS8" ||
		cert.Spec.PrivateKey.RotationPolicy != "Never" {
		t.Fatal("unexpected database Certificate profile")
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	var got BaoDatabaseDataCertificate
	if err := json.Unmarshal(raw, &got); err != nil || ValidateBaoDatabaseDataCertificate(p, got) != nil {
		t.Fatal("the exact Certificate did not survive its wire round trip")
	}
	badSpec := bytes.Replace(raw, []byte(`"spec":{`), []byte(`"spec":{"dnsNames":["foreign.example"],`), 1)
	if json.Unmarshal(badSpec, &got) == nil {
		t.Fatal("unexpected SAN accepted by Certificate decoder")
	}
	badShape := p
	badShape.Key.RequestID = "another"
	if _, err := BuildBaoDatabaseDataCertificate(badShape); err == nil {
		t.Fatal("publication with another order's binding was accepted")
	}
	next := p
	next.Enrollment.Generation = kindPKITestID(99)
	replacement, err := BuildBaoDatabaseDataCertificate(next)
	if err != nil || replacement.Metadata.Name == name || ValidateBaoDatabaseDataCertificate(next, cert) == nil {
		t.Fatal("enrollment replacement can reuse the previous Certificate")
	}
}

func TestBaoDatabaseDataCertificateSource(t *testing.T) {
	f := newDatabaseDataCertificateFixture(t)
	dir := t.TempDir()
	cfg := BaoDatabaseDataCertificateSourceConfig{KubernetesOrigin: "https://kubernetes.example:6443", KubernetesCAFile: filepath.Join(dir, "api-ca.crt"),
		KubernetesTokenFile: filepath.Join(dir, "token"), PodName: "iori-api-1", PodUID: kindPKITestID(20), Anchors: f.anchors}
	writeDatabaseTokenFixture(t, cfg.KubernetesCAFile, f.anchors["root.crt"])
	source, err := NewBaoDatabaseDataCertificateSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	transport := source.api.client.Transport.(*http.Transport)
	if transport.Proxy != nil || transport.TLSClientConfig.InsecureSkipVerify ||
		transport.TLSClientConfig.ServerName != "kubernetes.example" || transport.TLSClientConfig.RootCAs == nil {
		t.Fatal("expected direct API transport pinned to the installed CA and TLS name")
	}
	changeToken := func(change func(map[string]any)) string {
		t.Helper()
		token := databaseTokenTestJWT(t, time.Now(), kubernetesIssuer, func(claims map[string]any) {
			claims["sub"] = "system:serviceaccount:prt-iori:iori-api"
			claims["kubernetes.io"] = map[string]any{"namespace": "prt-iori",
				"serviceaccount": map[string]string{"name": "iori-api", "uid": kindPKITestID(21)},
				"pod":            map[string]string{"name": cfg.PodName, "uid": cfg.PodUID}}
			if change != nil {
				change(claims)
			}
		})
		writeDatabaseTokenFixture(t, cfg.KubernetesTokenFile, token)
		return token
	}
	credential := changeToken(nil)
	path := "/api/v1/namespaces/prt-iori/secrets/" + f.certificate.Metadata.Name
	var calls int
	secret := f.secret
	source.api.client.Transport = databaseDataCertificateTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "kubernetes.example:6443" || r.URL.RequestURI() != path ||
			r.Header.Get("Authorization") != "Bearer "+credential {
			t.Error("unexpected Kubernetes object request or credential")
		}
		raw, err := json.Marshal(secret)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Request: r, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	for i := range 2 {
		credential = changeToken(func(claims map[string]any) { claims["jti"] = kindPKITestID(22 + i) })
		got, err := source.LoadCertificate(t.Context(), f.entry)
		if err != nil || len(got.Certificate) != 2 || !got.Leaf.Equal(f.leaf) ||
			!got.PrivateKey.(*ecdsa.PrivateKey).PublicKey.Equal(&f.leafKey.PublicKey) {
			t.Fatalf("confirmed database TLS pair unavailable: %v", err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*baoDatabaseDataTLSSecret, *dborderowner.OpenBaoDatabaseDataIssuerEnrollment)
	}{
		{"other name", func(s *baoDatabaseDataTLSSecret, _ *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			s.Metadata.Name = "foreign"
		}},
		{"issuer provenance", func(s *baoDatabaseDataTLSSecret, _ *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			s.Metadata.Annotations["cert-manager.io/issuer-name"] = "foreign"
		}},
		{"unrelated CA", func(s *baoDatabaseDataTLSSecret, _ *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			s.Data["ca.crt"] = []byte(kindPKIPublicPEM(f.leaf))
		}},
		{"other private key", func(s *baoDatabaseDataTLSSecret, _ *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			s.Data["tls.key"] = databaseDataCertificateTestKey(t, kindPKITestKey(t))
		}},
		{"renewed leaf with the same key", func(s *baoDatabaseDataTLSSecret, _ *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			_, s.Data["tls.crt"] = f.issue(t, func(leaf *x509.Certificate) { leaf.SerialNumber = big.NewInt(5) })
		}},
		{"incorrect EKU with matching hash", func(s *baoDatabaseDataTLSSecret, e *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			leaf, cert := f.issue(t, func(leaf *x509.Certificate) { leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
			s.Data["tls.crt"], e.CertificateSHA256 = cert, sha256.Sum256(leaf.Raw)
		}},
		{"expired leaf with matching hash", func(s *baoDatabaseDataTLSSecret, e *dborderowner.OpenBaoDatabaseDataIssuerEnrollment) {
			leaf, cert := f.issue(t, func(leaf *x509.Certificate) {
				leaf.NotBefore = time.Now().Add(-time.Hour)
				leaf.NotAfter = time.Now().Add(-time.Minute)
			})
			s.Data["tls.crt"], e.CertificateSHA256 = cert, sha256.Sum256(leaf.Raw)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret = f.secret
			secret.Data = maps.Clone(secret.Data)
			secret.Metadata.Annotations = maps.Clone(secret.Metadata.Annotations)
			entry := f.entry
			tc.change(&secret, &entry)
			got, err := source.LoadCertificate(t.Context(), entry)
			if err == nil || got.PrivateKey != nil || strings.Contains(err.Error(), credential) ||
				strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatal("a mismatched Kubernetes Secret was accepted or leaked")
			}
		})
	}
	callsBefore := calls
	changeToken(func(claims map[string]any) {
		claims["aud"] = []string{kubernetesIssuer, "https://foreign.example"}
	})
	if got, err := source.LoadCertificate(t.Context(), f.entry); err == nil || got.PrivateKey != nil || calls != callsBefore {
		t.Fatal("wrong audience reached the Kubernetes API")
	}
	for _, account := range []string{"iori-proxy", "foreign-reader"} {
		changeToken(func(claims map[string]any) {
			claims["sub"] = "system:serviceaccount:prt-iori:" + account
			identity := claims["kubernetes.io"].(map[string]any)
			identity["serviceaccount"] = map[string]string{"name": account, "uid": kindPKITestID(21)}
		})
		if got, err := source.LoadCertificate(t.Context(), f.entry); !errors.Is(err, errDatabaseKubernetesToken) ||
			got.PrivateKey != nil || calls != callsBefore {
			t.Fatalf("%s identity reached the Kubernetes API: %v", account, err)
		}
	}
	credential = changeToken(nil)
	incomplete := f.entry
	incomplete.CertificateSHA256 = [sha256.Size]byte{}
	if got, err := source.LoadCertificate(t.Context(), incomplete); err == nil || got.PrivateKey != nil || calls != callsBefore {
		t.Fatal("an unpinned enrollment reached the Kubernetes API")
	}
}

func TestVerifyBaoDatabaseDataCertificateIssuance(t *testing.T) {
	f := newDatabaseDataCertificateFixture(t)
	certificate := f.certificate
	certificate.Metadata.UID, certificate.Metadata.ResourceVersion, certificate.Metadata.Generation = kindPKITestID(10), "10", 1
	certificate.Status = &BaoDatabaseDataCertificateStatus{Revision: 1, NotBefore: f.leaf.NotBefore, NotAfter: f.leaf.NotAfter,
		Conditions: []BaoDatabaseDataCertificateCondition{{Type: "Ready", Status: "True", ObservedGeneration: 1}}}
	request := baoDatabaseDataCertificateRequest{APIVersion: databaseDataCertificateVersion, Kind: "CertificateRequest",
		Metadata: BaoDatabaseDataCertificateMetadata{Name: certificate.Metadata.Name + "-1", Namespace: certificate.Metadata.Namespace,
			UID: kindPKITestID(11), ResourceVersion: "11",
			OwnerReferences: []baoDatabaseDataCertificateOwnerReference{{APIVersion: databaseDataCertificateVersion, Kind: "Certificate",
				Name: certificate.Metadata.Name, UID: certificate.Metadata.UID}},
			Annotations: map[string]string{"cert-manager.io/certificate-name": certificate.Metadata.Name, "cert-manager.io/certificate-revision": "1"},
		}}
	request.Spec.IssuerRef, request.Spec.Usages, request.Spec.Duration = certificate.Spec.IssuerRef, certificate.Spec.Usages, certificate.Spec.Duration
	request.Spec.Username, request.Spec.UID = "system:serviceaccount:prt-cert-manager:cert-manager", kindPKITestID(12)
	request.Spec.Request = f.csr(t, f.leafKey)
	request.Status.Certificate, request.Status.CA = f.secret.Data["tls.crt"], f.secret.Data["ca.crt"]
	request.Status.Conditions = []BaoDatabaseDataCertificateCondition{
		{Type: "Approved", Status: "True"}, {Type: "Ready", Status: "True", Reason: "Issued"},
	}
	verify := func(r baoDatabaseDataCertificateRequest) (DatabaseDataEnrollmentDesired, error) {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return VerifyBaoDatabaseDataCertificateIssuance(f.publication, certificate, raw, kindPKITestID(12), f.anchors)
	}
	got, err := verify(request)
	if err != nil || got.Publication != f.publication || got.CertificatePEM != kindPKIPublicPEM(f.leaf) ||
		got.CertificateSPKISHA256 != sha256.Sum256(f.leaf.RawSubjectPublicKeyInfo) {
		t.Fatalf("could not verify public issuance: %v", err)
	}
	otherCSR := request
	otherCSR.Spec.Request = f.csr(t, kindPKITestKey(t))
	if _, err := verify(otherCSR); err == nil {
		t.Fatal("certificate whose key differed from the public CSR was accepted")
	}
	otherRequester := request
	otherRequester.Spec.UID = kindPKITestID(25)
	if _, err := verify(otherRequester); err == nil {
		t.Fatal("another cert-manager actor was accepted")
	}
	certificate.Status.Revision = 2
	if _, err := verify(request); err == nil {
		t.Fatal("revision one was accepted after the Certificate moved to revision two")
	}
	renewedLeaf, renewedChain := f.issue(t, func(template *x509.Certificate) { template.SerialNumber = big.NewInt(5) })
	request.Metadata.Name = certificate.Metadata.Name + "-2"
	request.Metadata.Annotations["cert-manager.io/certificate-revision"] = "2"
	request.Status.Certificate = renewedChain
	if got, err := verify(request); err != nil || got.CertificatePEM != kindPKIPublicPEM(renewedLeaf) || got.CertificatePEM == kindPKIPublicPEM(f.leaf) {
		t.Fatalf("the current request did not yield the renewed leaf: %v", err)
	}
	for _, tc := range []struct {
		name, suffix, revision string
	}{
		{"older annotation", "2", "1"},
		{"future annotation", "2", "3"},
		{"future request", "3", "3"},
		{"older request name", "1", "2"},
		{"zero revision", "0", "0"},
		{"missing annotation", "2", ""},
		{"malformed revision", "2", "2.0"},
		{"noncanonical revision", "02", "02"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mismatched := request
			mismatched.Metadata.Name = certificate.Metadata.Name + "-" + tc.suffix
			mismatched.Metadata.Annotations = maps.Clone(request.Metadata.Annotations)
			mismatched.Metadata.Annotations["cert-manager.io/certificate-revision"] = tc.revision
			if _, err := verify(mismatched); err == nil {
				t.Fatal("nonmatching request identity was accepted")
			}
		})
	}
	wrongOwner := request
	wrongOwner.Metadata.OwnerReferences = append([]baoDatabaseDataCertificateOwnerReference(nil), request.Metadata.OwnerReferences...)
	wrongOwner.Metadata.OwnerReferences[0].UID = kindPKITestID(25)
	if _, err := verify(wrongOwner); err == nil {
		t.Fatal("a request owned by a previous Certificate lifetime was accepted")
	}
	certificate.Metadata.Generation = 2
	certificate.Status.Conditions[0].ObservedGeneration = 2
	if _, err := verify(request); err == nil {
		t.Fatal("a replacement Certificate generation was accepted")
	}
	certificate.Metadata.Generation = 1
	certificate.Status.Conditions[0].ObservedGeneration = 1
	certificate.Status.Revision = 0
	if _, err := verify(request); err == nil {
		t.Fatal("a zero Certificate status revision was accepted")
	}
}

type databaseDataCertificateTransport func(*http.Request) (*http.Response, error)

func (f databaseDataCertificateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type databaseDataCertificateFixture struct {
	publication  dborderowner.Publication
	entry        dborderowner.OpenBaoDatabaseDataIssuerEnrollment
	certificate  BaoDatabaseDataCertificate
	secret       baoDatabaseDataTLSSecret
	anchors      map[string]string
	issuer, leaf *x509.Certificate
	key, leafKey *ecdsa.PrivateKey
}

func newDatabaseDataCertificateFixture(t *testing.T) databaseDataCertificateFixture {
	t.Helper()
	_, desired := databaseDataEnrollmentFixture("https://openbao.example")
	cert, err := BuildBaoDatabaseDataCertificate(desired.Publication)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, issuerKey := kindPKITestKey(t), kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, 24*time.Hour, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind "+kindD5BindingClientCA+" CA", 2, 0, now, time.Hour, issuerKey, root, rootKey)
	f := databaseDataCertificateFixture{publication: desired.Publication, certificate: cert, issuer: issuer, key: issuerKey, leafKey: kindPKITestKey(t),
		anchors: map[string]string{"root.crt": kindPKIPublicPEM(root), kindD5BindingClientCA + ".ca.crt": kindPKIPublicPEM(issuer)}}
	var chain []byte
	f.leaf, chain = f.issue(t, nil)
	p := desired.Publication
	f.entry = dborderowner.OpenBaoDatabaseDataIssuerEnrollment{SourceID: p.Binding.SourceID, Enrollment: p.Enrollment,
		CertificateSHA256: sha256.Sum256(f.leaf.Raw), TokenTTL: time.Second}
	f.secret = baoDatabaseDataTLSSecret{APIVersion: "v1", Kind: "Secret", Type: "kubernetes.io/tls",
		Metadata: BaoDatabaseDataCertificateMetadata{Name: cert.Spec.SecretName, Namespace: cert.Metadata.Namespace, UID: kindPKITestID(3), ResourceVersion: "4",
			Annotations: map[string]string{
				"cert-manager.io/certificate-name": cert.Metadata.Name, "cert-manager.io/common-name": cert.Spec.CommonName,
				"cert-manager.io/issuer-name": cert.Spec.IssuerRef.Name, "cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io",
				databaseDataCertEnrollmentPin: cert.Spec.SecretTemplate.Annotations[databaseDataCertEnrollmentPin],
			}},
		Data: map[string][]byte{"tls.crt": chain, "tls.key": databaseDataCertificateTestKey(t, f.leafKey), "ca.crt": []byte(kindPKIPublicPEM(root))},
	}
	return f
}

func (f databaseDataCertificateFixture) issue(t *testing.T, change func(*x509.Certificate)) (*x509.Certificate, []byte) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: f.certificate.Spec.CommonName},
		NotBefore: f.issuer.NotBefore, NotAfter: f.issuer.NotBefore.Add(30 * time.Minute),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if change != nil {
		change(template)
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, f.issuer, &f.leafKey.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	chain := []byte(kindPKIPublicPEM(leaf) + kindPKIPublicPEM(f.issuer))
	return leaf, chain
}

func (f databaseDataCertificateFixture) csr(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: f.certificate.Spec.CommonName}}
	raw, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})
}

func databaseDataCertificateTestKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}
