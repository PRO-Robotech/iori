// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

const publicationTestWriterUID = "5e9f20ba-502c-4b09-9783-1d9b5c8be0cd"

func TestCertificatePublicationReconcilesCurrentIssuerAndPreservesSealedPins(t *testing.T) {
	for _, fault := range []string{"", "foreign creator", "foreign owner", "non-controller owner", "older revision",
		"unapproved request", "stale status", "wrong leaf key", "publisher server instead of client", "moved Certificate", "moved CertificateRequest"} {
		t.Run(fault, func(t *testing.T) {
			f := newCertificatePublicationFixture(t, fault)
			if err := f.reconcile(t); fault != "" {
				if err == nil || f.writes != 0 {
					t.Fatalf("unconfirmed request changed the destination: %v", err)
				}
				return
			} else if err != nil || f.writes != 1 || !f.destination.Immutable {
				t.Fatalf("current issuance did not seal the publication: %v", err)
			}
			want := f.destination.Data[applicationPublisherPublicKey]
			f.renew(t, false)
			if err := f.reconcile(t); err != nil || f.writes != 1 || f.destination.Data[applicationPublisherPublicKey] != want {
				t.Fatalf("same-key renewal changed the publication: %v", err)
			}
			f.renew(t, true)
			if err := f.reconcile(t); err == nil || f.writes != 1 || f.destination.Data[applicationPublisherPublicKey] != want {
				t.Fatalf("new key replaced the sealed publication: %v", err)
			}
		})
	}
}

type certificatePublicationFixture struct {
	mu          sync.Mutex
	now         time.Time
	api         kubernetesAPI
	group       certificatePublicationGroup
	fault       string
	anchors     map[string]string
	inventory   certificatePublicationInventorySpec
	objects     map[string]map[string]any
	revisions   map[string]int64
	keys        map[string]*ecdsa.PrivateKey
	caKeys      map[string]*ecdsa.PrivateKey
	authorities map[string]*x509.Certificate
	destination publishedConfigMap
	writes      int
	proofReads  map[string]int
}

func newCertificatePublicationFixture(t *testing.T, fault string) *certificatePublicationFixture {
	t.Helper()
	f := &certificatePublicationFixture{now: time.Now().UTC().Truncate(time.Second), group: certificatePublicationGroup{kindPublisherNamespace, "application-publisher"},
		fault: fault, anchors: map[string]string{}, keys: map[string]*ecdsa.PrivateKey{}, caKeys: map[string]*ecdsa.PrivateKey{},
		objects: map[string]map[string]any{}, authorities: map[string]*x509.Certificate{}, revisions: map[string]int64{}, proofReads: map[string]int{}}
	f.inventory = certificatePublicationInventorySpec{Version: 1, Certificates: map[string]certificatePublicationTarget{}}
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, f.now, kindPKIRootTTL, rootKey, nil, rootKey)
	f.anchors["root.crt"] = kindPKIPublicPEM(root)
	for i, role := range f.roles(t) {
		if f.authorities[role.authority] == nil {
			key := kindPKITestKey(t)
			ca := kindPKITestCA(t, "Iori Kind "+role.authority+" CA", int64(8+i), 0, f.now, kindPKICATTL, key, root, rootKey)
			f.anchors[role.authority+".ca.crt"] = kindPKIPublicPEM(ca)
			f.authorities[role.authority], f.caKeys[role.authority] = ca, key
		}
		f.keys[role.name] = kindPKITestKey(t)
		name := "tls-" + role.name
		f.inventory.Certificates[role.name] = certificatePublicationTarget{Name: name, Secret: name}
		f.install(t, i, role)
	}
	data, err := json.Marshal(f.inventory)
	if err != nil {
		t.Fatal(err)
	}
	f.objects["/api/v1/namespaces/"+f.group.namespace+"/configmaps/"+certificatePublicationInventory] = map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "immutable": true,
		"metadata": f.helmMetadata(certificatePublicationInventory, publicationFixtureUID(80), "100"),
		"data":     map[string]string{"certificates.json": string(data)},
	}
	f.destination = publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap",
		Metadata: configMetadata{Name: applicationPublisherPublicMap, Namespace: f.group.namespace, UID: publicationFixtureUID(99), ResourceVersion: "16",
			Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			Annotations: map[string]string{releaseOwner: f.group.release, "meta.helm.sh/release-namespace": f.group.namespace}}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.RawQuery != "" {
			t.Error("unexpected publication API credentials")
		}
		_, _, destination := publicTrustTarget(applicationPublisherPublicMap)
		switch r.URL.Path {
		case "/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
				"metadata": map[string]string{"name": "cert-manager", "namespace": "prt-cert-manager", "uid": publicationTestWriterUID, "resourceVersion": "42"}})
		case destination:
			if r.Method == http.MethodPatch {
				var patch struct {
					Metadata  configMetadata
					Immutable bool
					Data      map[string]string
				}
				if json.NewDecoder(r.Body).Decode(&patch) != nil || !patch.Immutable || f.destination.Immutable ||
					patch.Metadata.UID != f.destination.Metadata.UID || patch.Metadata.ResourceVersion != f.destination.Metadata.ResourceVersion {
					t.Error("publication used an unsafe CAS")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				f.writes++
				f.destination.Immutable, f.destination.Data, f.destination.Metadata.ResourceVersion = true, patch.Data, "17"
			}
			_ = json.NewEncoder(w).Encode(f.destination)
		default:
			obj := f.objects[r.URL.Path]
			if obj == nil || r.Method != http.MethodGet {
				t.Errorf("unexpected certificate API read %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			f.proofReads[r.URL.Path]++
			if f.proofReads[r.URL.Path] > 1 && (f.fault == "moved Certificate" && obj["kind"] == "Certificate" ||
				f.fault == "moved CertificateRequest" && obj["kind"] == "CertificateRequest") {
				obj["metadata"].(map[string]any)["resourceVersion"] = "250"
			}
			_ = json.NewEncoder(w).Encode(obj)
		}
	}))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.api = kubernetesAPI{origin: *origin, client: server.Client(), token: "fixture"}
	return f
}

func (f *certificatePublicationFixture) reconcile(t *testing.T) error {
	return f.api.reconcileCertificatePublication(t.Context(), f.group, databaseKindPKIProfile, false, f.now, f.anchors, nil)
}

func (f *certificatePublicationFixture) roles(t *testing.T) []kindPKIRole {
	t.Helper()
	roles, err := baoCertificateVerificationRoles(f.group.namespace, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return roles
}

func (f *certificatePublicationFixture) renew(t *testing.T, newPinnedKey bool) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if newPinnedKey {
		f.keys[kindApplicationPublisherRole.name] = kindPKITestKey(t)
	}
	for index, role := range f.roles(t) {
		f.install(t, index, role)
	}
}

func (f *certificatePublicationFixture) helmMetadata(name, uid, rv string) map[string]any {
	return map[string]any{"name": name, "namespace": f.group.namespace, "uid": uid, "resourceVersion": rv,
		"annotations": map[string]string{releaseOwner: f.group.release, "meta.helm.sh/release-namespace": f.group.namespace},
		"labels":      map[string]string{"app.kubernetes.io/managed-by": "Helm"}}
}

func publicationFixtureUID(n int) string { return fmt.Sprintf("11111111-1111-4111-8111-%012d", n) }

func (f *certificatePublicationFixture) install(t *testing.T, index int, role kindPKIRole) {
	t.Helper()
	name := f.inventory.Certificates[role.name].Name
	uid := publicationFixtureUID(index + 1)
	f.revisions[role.name]++
	revision := f.revisions[role.name]
	key := f.keys[role.name]
	subject := pkix.Name{CommonName: role.commonName}
	csr := &x509.CertificateRequest{Subject: subject, DNSNames: role.dns}
	if role.uri != "" {
		parsed, err := url.Parse(role.uri)
		if err != nil {
			t.Fatal(err)
		}
		csr.URIs = []*url.URL{parsed}
	}
	csrKey := key
	if f.fault == "wrong leaf key" {
		csrKey = kindPKITestKey(t)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, csr, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	expires := f.now.Add(time.Hour + time.Duration(revision)*time.Second)
	cert := &x509.Certificate{SerialNumber: big.NewInt(revision), Subject: subject, DNSNames: role.dns, URIs: csr.URIs,
		NotAfter: expires, NotBefore: f.now.Add(-time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	switch {
	case role.codeSigning:
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case role.name == kindPublisherClient:
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if f.fault == "publisher server instead of client" {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
	default:
		t.Fatalf("unexpected publisher certificate %q", role.name)
	}
	ca := f.authorities[role.authority]
	leaf, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, f.caKeys[role.authority])
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	issuer := certificatePublicationIssuer{Name: "bao-" + role.name, Kind: "Issuer", Group: "cert-manager.io"}
	meta := f.helmMetadata(name, uid, strconv.FormatInt(revision+10, 10))
	meta["generation"] = 1
	root := "/apis/cert-manager.io/v1/namespaces/" + f.group.namespace
	observed := 1
	if f.fault == "stale status" {
		observed = 0
	}
	f.objects[root+"/certificates/"+name] = map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "metadata": meta,
		"spec": map[string]any{"secretName": name, "issuerRef": issuer},
		"status": map[string]any{"revision": revision, "notAfter": expires, "conditions": []map[string]any{
			{"type": "Ready", "status": "True", "observedGeneration": observed}}}}
	requestName := name + "-" + strconv.FormatInt(revision, 10)
	annotations := map[string]string{"cert-manager.io/certificate-name": name, "cert-manager.io/certificate-revision": strconv.FormatInt(revision, 10)}
	owner := map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": name, "uid": uid, "controller": true}
	writer := publicationTestWriterUID
	conditions := []map[string]string{{"type": "Approved", "status": "True"}, {"type": "Ready", "status": "True", "reason": "Issued"}}
	switch f.fault {
	case "foreign creator":
		writer = publicationFixtureUID(200)
	case "foreign owner":
		owner["uid"] = publicationFixtureUID(201)
	case "non-controller owner":
		owner["controller"] = false
	case "older revision":
		annotations["cert-manager.io/certificate-revision"] = "0"
	case "unapproved request":
		conditions = conditions[1:]
	}
	f.objects[root+"/certificaterequests/"+requestName] = map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest",
		"metadata": map[string]any{"name": requestName, "namespace": f.group.namespace, "uid": publicationFixtureUID(20 + index*10 + int(revision)),
			"resourceVersion": "91", "annotations": annotations, "ownerReferences": []map[string]any{owner}},
		"spec": map[string]any{"issuerRef": issuer, "request": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			"uid": writer, "username": "system:serviceaccount:prt-cert-manager:cert-manager"},
		"status": map[string]any{"certificate": chain, "conditions": conditions}}
}
