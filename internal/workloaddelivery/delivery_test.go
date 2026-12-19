// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	testPod        = "8d273553-0c87-4a17-bb5f-256fc7e3342a"
	testForeignPod = "5effbc4f-c0c1-4637-a8ec-a62ff0614c0f"
	testAssertion  = "projected.workload.assertion"
)

func TestDeliverDirectVaultPinnedWorkload(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name       string
		want       error
		wantIssuer int32
		wantVault  int32
	}{
		{"exact batch", nil, 1, 2},
		{"explicitly empty bindings", nil, 0, 0},
		{"missing bindings", ErrConfig, 0, 0},
		{"empty bindings with shared audience", ErrConfig, 0, 0},
		{"wrong pod grant", ErrIssuer, 1, 0},
		{"repeated JTI", ErrIssuer, 1, 0},
		{"short batch", ErrIssuer, 1, 0},
		{"issuer redirect", ErrIssuer, 1, 0},
		{"wrong issuer CA", ErrIssuer, 0, 0},
		{"wrong Vault CA", ErrVault, 1, 0},
		{"wrong Vault version", ErrVault, 1, 2},
		{"partial Vault document", ErrVault, 1, 2},
		{"unexpected Vault auth", ErrVault, 1, 2},
		{"vault redirect", ErrVault, 1, 1},
		{"non-versioned API path", ErrConfig, 0, 0},
		{"ambiguous audience", ErrConfig, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := deliveryFixture()
			var issuerCalls, vaultCalls, redirects atomic.Int32
			keys := make(chan grantReply, 2)
			vault := isolatedTestHTTPS(t, func(w http.ResponseWriter, r *http.Request) {
				call := vaultCalls.Add(1)
				select {
				case grant := <-keys:
					if grant.AccessToken != r.Header.Get("X-Vault-Token") || r.Method != http.MethodGet ||
						r.URL.Path != "/v1/"+grant.Path || r.URL.RawQuery != "version="+grant.Version {
						t.Error("Vault received a different token, path or physical version")
					}
				default:
					t.Error("Vault received an extra request")
				}
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Header.Get("X-Vault-Namespace") != "installation/workloads" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cache-Control") != "no-store" {
					t.Error("Vault transport did not isolate the Pod credential or namespace")
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case tt.name == "vault redirect":
					w.Header().Set("Location", "/other")
					w.WriteHeader(http.StatusTemporaryRedirect)
				case call == 1:
					fmt.Fprint(w, `{"data":{"metadata":{"version":1,"destroyed":false,"deletion_time":""},"data":{"alpha":"a","beta":"","excluded":"omitted"}},"auth":null}`)
				case tt.name == "wrong Vault version":
					fmt.Fprint(w, `{"data":{"metadata":{"version":18,"destroyed":false,"deletion_time":""},"data":{"url":"wrong version"}}}`)
				case tt.name == "partial Vault document":
					fmt.Fprint(w, `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":""},"data":{}}}`)
				case tt.name == "unexpected Vault auth":
					fmt.Fprint(w, `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":""},"data":{"url":"value"}},"auth":{"client_token":"unexpected"}}`)
				default:
					fmt.Fprint(w, `{"data":{"metadata":{"version":17,"destroyed":false,"deletion_time":"","custom_metadata":null},"data":{"url":"pinned database"}}}`)
				}
			})
			defer vault.Close()
			issuer := isolatedTestHTTPS(t, func(w http.ResponseWriter, r *http.Request) {
				issuerCalls.Add(1)
				if r.URL.RequestURI() != issuerPath {
					redirects.Add(1)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				raw, _ := io.ReadAll(r.Body)
				var request grantRequest
				wantRefs := []Reference{{Path: "kv/data/published", Version: "1"}, {Path: "database/kv/data/account", Version: "17"}}
				if !jwsv1.DecodeCanonical(raw, &request) || request.Version != 1 || !jwsv1.ValidJTI(request.AttemptID) ||
					request.PodUID != testPod || request.Scope != c.Scope || request.SubjectTokenAudience != c.SubjectTokenAudience ||
					request.VaultAudience != c.VaultAudience || !reflect.DeepEqual(request.References, wantRefs) ||
					r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Method != http.MethodPost ||
					r.Header.Get("Authorization") != "Bearer "+testAssertion ||
					r.Header.Get("X-Vault-Token") != "" || strings.Contains(string(raw), testAssertion) {
					t.Error("Kaname did not receive the scoped batch and the projected Pod credential")
				}
				if tt.name == "issuer redirect" {
					w.Header().Set("Location", "/other")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				issued := time.Now().UTC().Truncate(time.Second)
				resp := grantResponse{Version: 1, AttemptID: request.AttemptID}
				jti := ids.NewID("tok")
				for i, ref := range wantRefs {
					expected := grantExpectation{
						Scope: request.Scope, Reference: ref, PodUID: request.PodUID, AttemptID: request.AttemptID,
						Audience: c.VaultAudience, Issuer: c.Issuer, SubjectID: c.SubjectID, KeyID: c.KeyID,
					}
					if i == 1 && tt.name == "wrong pod grant" {
						expected.PodUID = testForeignPod
					}
					header, claims := workloadGrantTestWire(expected, issued, issued.Add(10*time.Second))
					if tt.name == "repeated JTI" {
						claims["jti"] = jti
					}
					token := signWorkloadGrantTestJSON(t, key, canonicalWorkloadGrantTestJSON(t, header), canonicalWorkloadGrantTestJSON(t, claims))
					grant := grantReply{Reference: ref, AccessToken: token}
					resp.Grants = append(resp.Grants, grant)
					keys <- grant
				}
				// The provider may return a different order. The client pairs by exact reference.
				resp.Grants[0], resp.Grants[1] = resp.Grants[1], resp.Grants[0]
				if tt.name == "short batch" {
					resp.Grants = resp.Grants[:1]
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, canonicalWorkloadGrantTestJSON(t, resp))
			})
			defer issuer.Close()
			c.KanameOrigin, c.VaultOrigin = issuer.URL, vault.URL
			switch tt.name {
			case "explicitly empty bindings":
				c.Bindings = []Binding{}
			case "missing bindings":
				c.Bindings = nil
			case "empty bindings with shared audience":
				c.Bindings = []Binding{}
				c.SubjectTokenAudience = c.VaultAudience
			case "non-versioned API path":
				c.Bindings[0].Path = "sys/policies"
			case "ambiguous audience":
				c.SubjectTokenAudience = c.VaultAudience
			}
			trust := Trust{KanameRootCAs: rootsForTest(issuer), VaultRootCAs: rootsForTest(vault), SigningKey: &key.PublicKey}
			switch tt.name {
			case "wrong issuer CA":
				trust.KanameRootCAs = trust.VaultRootCAs
			case "wrong Vault CA":
				trust.VaultRootCAs = trust.KanameRootCAs
			}
			values, err := Deliver(t.Context(), c, trust, testPod, []byte(testAssertion))
			if err != tt.want || issuerCalls.Load() != tt.wantIssuer || vaultCalls.Load() != tt.wantVault || redirects.Load() != 0 {
				t.Fatalf("delivery error %v, issuer calls %d, Vault calls %d, redirects %d", err, issuerCalls.Load(), vaultCalls.Load(), redirects.Load())
			}
			want := []Value(nil)
			if tt.name == "explicitly empty bindings" {
				want = []Value{}
			} else if tt.want == nil {
				want = []Value{{FileName: "first", Version: 1, Value: "a"}, {FileName: "second", Version: 1, Value: ""},
					{FileName: "database", Version: 17, Value: "pinned database"}}
			}
			if !reflect.DeepEqual(values, want) {
				t.Fatal("delivery returned a partial or different set of selected values")
			}
		})
	}
}

func isolatedTestHTTPS(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: private}}}
	server.StartTLS()
	return server
}

func deliveryFixture() Config {
	return Config{
		Version: 1,
		Scope: Scope{
			InstallationID: "install", ClusterID: "cluster", AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg",
			EnvironmentID: "ien-0123456789abcdefg", ComponentID: "worker", NamespaceUID: "bb9c2ec2-6a1c-45bf-b16d-5a05f9b88792",
			ServiceAccountUID: "cda30db7-0937-4094-8637-16549277286d", ProfileID: "profile", VaultNamespace: "installation/workloads",
			ProfileDigest: "sha256:" + strings.Repeat("a", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("b", 64),
			AssignmentGeneration: "3", Revision: "5",
		},
		Issuer: "https://kaname.example", SubjectID: "service_account:profile-workload", KeyID: "grant-v1",
		SubjectTokenAudience: "kaname/workload", VaultAudience: "vault/workload",
		Bindings: []Binding{
			{Reference: Reference{Path: "kv/data/published", Version: "1"}, Kind: "config", Key: "alpha", FileName: "first"},
			{Reference: Reference{Path: "kv/data/published", Version: "1"}, Kind: "config", Key: "beta", FileName: "second"},
			{Reference: Reference{Path: "database/kv/data/account", Version: "17"}, Kind: "database", Key: "url", FileName: "database", DatabaseBindingDigest: "sha256:" + strings.Repeat("c", 64)},
		},
	}
}

func rootsForTest(server *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return pool
}
