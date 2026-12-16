// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCNPGPublicAuthorityTrustsOnlyItsPostgresIssuer(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	rootPEM := kindPKIPublicPEM(root)
	type trustPair struct {
		issuer, anchor, leaf *x509.Certificate
	}
	makePair := func(authority string, serial int64) trustPair {
		key := kindPKITestKey(t)
		name := "Iori Kind " + authority + " CA"
		issuer := kindPKITestCA(t, name, serial, 0, now, kindPKICATTL, key, root, rootKey)
		anchor := kindPKITestCA(t, name, serial+1, 0, now, kindDatabaseAnchorTTL, key, nil, key)
		return trustPair{issuer, anchor, cnpgTestLeaf(t, issuer, key, now, serial+2)}
	}
	iori := makePair("iori-postgres", 10)
	kaname := makePair("kaname-postgres", 20)

	for _, pair := range []struct {
		authority string
		allowed   trustPair
		foreign   trustPair
	}{
		{"iori-postgres", iori, kaname},
		{"kaname-postgres", kaname, iori},
	} {
		t.Run(pair.authority, func(t *testing.T) {
			issuerPEM := kindPKIPublicPEM(pair.allowed.issuer)
			anchorPEM := kindPKIPublicPEM(pair.allowed.anchor)
			verified, err := cnpgPublicAuthority([]byte(rootPEM), []byte(issuerPEM), []byte(anchorPEM), pair.authority, now)
			if err != nil || string(verified) != anchorPEM {
				t.Fatalf("unexpected PostgreSQL trust anchor result: %v", err)
			}
			for _, candidate := range []struct {
				root, issuer, anchor string
				at                   time.Time
			}{
				{rootPEM, kindPKIPublicPEM(pair.foreign.issuer), anchorPEM, now},
				{rootPEM, issuerPEM, kindPKIPublicPEM(pair.foreign.anchor), now},
				{rootPEM, issuerPEM, issuerPEM, now},
				{rootPEM, issuerPEM, anchorPEM + rootPEM, now},
				{rootPEM, issuerPEM, anchorPEM, now.Add(kindDatabaseAnchorTTL)},
			} {
				if _, err := cnpgPublicAuthority([]byte(candidate.root), []byte(candidate.issuer), []byte(candidate.anchor), pair.authority, candidate.at); err == nil {
					t.Fatal("accepted an invalid PostgreSQL CA chain")
				}
			}

			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(verified) {
				t.Fatal("Go could not load the published PEM certificate")
			}
			intermediates := x509.NewCertPool()
			intermediates.AddCert(root)
			intermediates.AddCert(pair.allowed.issuer)
			intermediates.AddCert(pair.foreign.issuer)
			for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
				options := x509.VerifyOptions{
					Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage},
				}
				if _, err := pair.allowed.leaf.Verify(options); err != nil {
					t.Fatalf("Go refused the intended issuer: %v", err)
				}
				if _, err := pair.foreign.leaf.Verify(options); err == nil {
					t.Fatal("Go accepted a sibling issuer signed by the same root")
				}
			}

			t.Run("OpenSSL", func(t *testing.T) {
				openssl, err := exec.LookPath("openssl")
				if err != nil {
					t.Skip("OpenSSL executable unavailable")
				}
				dir := t.TempDir()
				files := map[string]string{
					"anchor.pem":   string(verified),
					"chain.pem":    issuerPEM + kindPKIPublicPEM(pair.foreign.issuer) + rootPEM,
					"intended.pem": kindPKIPublicPEM(pair.allowed.leaf),
					"foreign.pem":  kindPKIPublicPEM(pair.foreign.leaf),
				}
				for name, contents := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				for _, purpose := range []string{"sslclient", "sslserver"} {
					for _, leaf := range []string{"intended.pem", "foreign.pem"} {
						command := exec.CommandContext(t.Context(), openssl, "verify", "-purpose", purpose,
							"-CAfile", "anchor.pem", "-untrusted", "chain.pem", leaf)
						command.Dir = dir
						result, err := command.CombinedOutput()
						if leaf == "intended.pem" && err != nil {
							t.Fatalf("OpenSSL %s refused the intended issuer: %v\n%s", purpose, err, result)
						}
						if leaf == "foreign.pem" && (err == nil || !bytes.Contains(result, []byte("verification failed"))) {
							t.Fatalf("OpenSSL %s did not verify the sibling rejection: %v\n%s", purpose, err, result)
						}
					}
				}
			})
		})
	}
}

func cnpgTestLeaf(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, now time.Time, serial int64) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "streaming_replica"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &kindPKITestKey(t).PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestCNPGPublicPublicationIsCreateOnlyAndReadsBack(t *testing.T) {
	for _, namespace := range []string{"prt-iori", "prt-kaname"} {
		t.Run(namespace, func(t *testing.T) {
			profile, err := cnpgProfileForNamespace(namespace)
			if err != nil {
				t.Fatal(err)
			}
			fixture := newCNPGPublicAPIFixture(t, profile)
			fixture.mu.Lock()
			fixture.ambiguousReply = profile.app + "-postgres-ca"
			fixture.mu.Unlock()
			if err := fixture.api.publishCNPGProfile(t.Context(), profile, []byte("test public CA")); err != nil {
				t.Fatal(err)
			}
			fixture.mu.Lock()
			owner := fixture.objects[profile.app+"-cnpg-owner"]
			ca := fixture.objects[profile.app+"-postgres-ca"]
			reads := fixture.reads
			creates := slices.Clone(fixture.created)
			fixture.mu.Unlock()
			wantOwner := map[string]string{"prt-iori": "iori_migrate", "prt-kaname": "kaname_migrator"}[namespace]
			if password, exists := owner.Data["password"]; !exists || password == nil || len(password) != 0 ||
				len(owner.Data) != 2 || string(owner.Data["username"]) != wantOwner || owner.Type != "kubernetes.io/basic-auth" ||
				!owner.Immutable || owner.Metadata.Annotations["cnpg.io/passwordPassthrough"] != "enabled" {
				t.Fatal("unexpected CNPG owner object")
			}
			if len(ca.Data) != 1 || string(ca.Data["ca.crt"]) != "test public CA" || ca.Type != "Opaque" ||
				!ca.Immutable || len(ca.Metadata.Annotations) != 0 {
				t.Fatal("unexpected public CA object")
			}
			wantCreates := []string{profile.app + "-postgres-ca", profile.app + "-cnpg-owner"}
			if !slices.Equal(creates, wantCreates) || reads != 4 {
				t.Fatalf("expected one write and fresh confirmation per object, got writes %v and %d reads", creates, reads)
			}
			if err := fixture.api.publishCNPGProfile(t.Context(), profile, []byte("test public CA")); err != nil {
				t.Fatal(err)
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.reads != 6 || !slices.Equal(fixture.created, wantCreates) {
				t.Fatal("rerunning the publisher attempted to write previously confirmed objects")
			}
		})
	}
	if _, err := cnpgProfileForNamespace("prt-openbao"); err == nil {
		t.Fatal("admitted an unrelated namespace")
	}
}

func TestCNPGPublicPublicationRejectsConflictAndSubstitution(t *testing.T) {
	profile, err := cnpgProfileForNamespace("prt-iori")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("conflicting owner", func(t *testing.T) {
		fixture := newCNPGPublicAPIFixture(t, profile)
		owner := profile.secret("iori-cnpg-owner", "kubernetes.io/basic-auth",
			projectedFiles{"username": []byte("iori_migrate"), "unplanned": {}},
			map[string]string{cnpgPasswordPassthrough: "enabled"})
		owner.Metadata.UID, owner.Metadata.ResourceVersion = "previous", "1"
		fixture.mu.Lock()
		fixture.objects[owner.Metadata.Name] = owner
		fixture.mu.Unlock()
		err := fixture.api.publishCNPGProfile(t.Context(), profile, []byte("test public CA"))
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		if err == nil || len(fixture.created) != 0 {
			t.Fatal("publication advanced past a preexisting incompatible owner object")
		}
	})
	t.Run("changed UID after create", func(t *testing.T) {
		fixture := newCNPGPublicAPIFixture(t, profile)
		fixture.mu.Lock()
		fixture.substituteUID = "iori-postgres-ca"
		fixture.mu.Unlock()
		err := fixture.api.publishCNPGProfile(t.Context(), profile, []byte("test public CA"))
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		if err == nil || !slices.Equal(fixture.created, []string{"iori-postgres-ca"}) {
			t.Fatal("publication advanced despite substitution before readback")
		}
	})
}

type cnpgPublicAPIFixture struct {
	api            *kubernetesAPI
	mu             sync.Mutex
	objects        map[string]cnpgPublicSecret
	reads          int
	created        []string
	ambiguousReply string
	substituteUID  string
}

func newCNPGPublicAPIFixture(t *testing.T, profile cnpgPublicProfile) *cnpgPublicAPIFixture {
	t.Helper()
	fixture := &cnpgPublicAPIFixture{objects: make(map[string]cnpgPublicSecret)}
	collection := "/api/v1/namespaces/" + profile.namespace + "/secrets"
	allowed := []string{profile.app + "-cnpg-owner", profile.app + "-postgres-ca"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		name := strings.TrimPrefix(r.URL.Path, collection+"/")
		switch {
		case r.Header.Get("Authorization") != "Bearer fixture" || r.URL.RawQuery != "":
			t.Errorf("unexpected Kubernetes API request for %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodGet && slices.Contains(allowed, name):
			fixture.reads++
			object, ok := fixture.objects[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if err := json.NewEncoder(w).Encode(object); err != nil {
				t.Error(err)
			}
		case r.Method == http.MethodPost && r.URL.Path == collection:
			var object cnpgPublicSecret
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&object); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			name := object.Metadata.Name
			if !slices.Contains(allowed, name) || object.Metadata.Namespace != profile.namespace {
				t.Errorf("unexpected target %s/%s", object.Metadata.Namespace, name)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fixture.created = append(fixture.created, name)
			object.Metadata.UID, object.Metadata.ResourceVersion = "created-"+name, "1"
			fixture.objects[name] = object
			if name == fixture.ambiguousReply {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if name == fixture.substituteUID {
				replacement := object
				replacement.Metadata.UID = "substituted"
				fixture.objects[name] = replacement
			}
			w.WriteHeader(http.StatusCreated)
			if err := json.NewEncoder(w).Encode(object); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected Kubernetes API %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	fixture.api = &kubernetesAPI{client: server.Client(), origin: *origin, token: "fixture"}
	return fixture
}
