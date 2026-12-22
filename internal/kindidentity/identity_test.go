// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestKindIdentityPublicationSealsAndConfirmsExactIntent(t *testing.T) {
	cfg := fixtureConfig()
	fixture := fixtureAPI(t, cfg)
	fixture.config.Metadata.Annotations[releaseOwner] = kanameRelease
	api := fixture.start(t)
	if err := api.publish(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	data, calls := fixture.saved()
	var intent, acl federationIntent
	if err := json.Unmarshal([]byte(data[intentFile]), &intent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(data[aclIntentFile]), &acl); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if intent.Issuer != fixture.discovery.Issuer || intent.Subject != controllerSubject ||
		intent.Module != cfg.Federation.Module || intent.AccountID != cfg.Federation.AccountID ||
		intent.ServiceAccountName != cfg.Federation.ServiceAccountName || intent.Audience != cfg.Federation.Audience ||
		intent.KeyAlgorithm != "RS256" || !ids.IsValid(intent.ClientID, "soc") ||
		intent.ExpiresAt < now.Add(45*time.Hour).Unix() || intent.ExpiresAt > now.Add(initialTrust).Unix() ||
		data[signerKey] != fixture.keys.Keys[0].KeyID || data[intentDigest] != digest([]byte(data[intentFile])) ||
		acl.Issuer != intent.Issuer || acl.PublicKeyPEM != intent.PublicKeyPEM || acl.Subject != aclSubject ||
		acl.Module != cfg.ACLFederation.Module || acl.AccountID != cfg.ACLFederation.AccountID ||
		acl.ServiceAccountName != cfg.ACLFederation.ServiceAccountName || acl.Audience != cfg.ACLFederation.Audience ||
		acl.KeyAlgorithm != "RS256" || !ids.IsValid(acl.ClientID, "soc") || acl.ClientID == intent.ClientID ||
		acl.ExpiresAt != intent.ExpiresAt || data[aclIntentDigest] != digest([]byte(data[aclIntentFile])) ||
		len(data) != 5 || calls != 1 {
		t.Fatal("publication did not seal the observed signer and both approved federation selections")
	}
	if err := api.publish(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	replay, calls := fixture.saved()
	if !maps.Equal(data, replay) || calls != 1 {
		t.Fatal("replay changed the immutable identity")
	}
}

func TestKindIdentityClientIDBoundaries(t *testing.T) {
	identity := publicIdentity{issuer: "https://issuer.fixture.test", kid: "signer"}
	selection := fixtureConfig().Federation
	now := time.Now()
	for _, tc := range []struct {
		clientID string
		valid    bool
	}{
		{"soc0123456789abcdefg", true},
		{"sochjkmnpqrstvwxyz00", true},
		{"acc0123456789abcdefg", false},
		{"soc0123456789abcdef", false},
		{"soc0123456789abcdefgh", false},
		{"soc0123456789abcdefo", false},
		{"soc0123456789abcdefG", false},
		{"soc0123456789abcdefg\n", false},
	} {
		raw, err := encodeIntent(identity.intent(selection, controllerSubject, tc.clientID, now.Add(time.Minute).Unix()))
		if err != nil {
			t.Fatal(err)
		}
		if _, got := identity.matchIntent(raw, digest(raw), selection, controllerSubject, now); got != tc.valid {
			t.Errorf("installed client ID %q accepted = %t, want %t", tc.clientID, got, tc.valid)
		}
	}
}

func TestKindIdentityRejectsAliasedACLTrust(t *testing.T) {
	identity := publicIdentity{issuer: kubernetesIssuer, kid: "signer", pem: "kube public key"}
	cfg, now := fixtureConfig(), time.Now()
	data, err := identity.initialData(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	var controller, acl federationIntent
	if err := json.Unmarshal([]byte(data[intentFile]), &controller); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(data[aclIntentFile]), &acl); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*federationIntent){
		"shared client":    func(intent *federationIntent) { intent.ClientID = controller.ClientID },
		"shared subject":   func(intent *federationIntent) { intent.Subject = controller.Subject },
		"shared audience":  func(intent *federationIntent) { intent.Audience = controller.Audience },
		"different signer": func(intent *federationIntent) { intent.PublicKeyPEM = "foreign key" },
		"different expiry": func(intent *federationIntent) { intent.ExpiresAt++ },
	} {
		t.Run(name, func(t *testing.T) {
			intent := acl
			change(&intent)
			raw, err := encodeIntent(intent)
			if err != nil {
				t.Fatal(err)
			}
			selected := maps.Clone(data)
			selected[aclIntentFile], selected[aclIntentDigest] = string(raw), digest(raw)
			if identity.matches(selected, cfg, now) {
				t.Fatal("sealed ACL trust accepted a different configuration")
			}
		})
	}
}

func TestManagedHTTPSIssuerAccountIDBoundaries(t *testing.T) {
	owner := ManagedHTTPSIssuerOwner{
		kubernetes: kubernetesAPI{client: http.DefaultClient},
		clusterID:  "cluster-a", vaultOrigin: "https://vault.fixture.test",
	}
	plan := kubeobserve.ManagedHTTPSIssuerPlan{
		ServiceAccount: "iori-web-0123456789abcdef0123456789abcdef",
		VaultOrigin:    owner.vaultOrigin,
	}
	plan.Deployment.ClusterID = owner.clusterID
	for _, tc := range []struct {
		namespace string
		valid     bool
	}{
		{"acc00000000000000000", true},
		{"acczzzzzzzzzzzzzzzzz", true},
		{"sva00000000000000000", false},
		{"acc-0000000000000000", false},
		{"acc0000000000000000u", false},
	} {
		plan.Namespace = tc.namespace
		if got := owner.validIssuerTarget(t.Context(), plan); got != tc.valid {
			t.Errorf("issuer namespace %q accepted = %t, want %t", tc.namespace, got, tc.valid)
		}
	}
}

func TestKindIdentityRejectsForeignDiscoveryKeyAndDestination(t *testing.T) {
	cfg := fixtureConfig()
	for _, tc := range []struct {
		name   string
		change func(*apiFixture)
	}{
		{"foreign issuer scheme", func(f *apiFixture) { f.discovery.Issuer = "http://issuer.fixture.test" }},
		{"foreign HTTPS issuer", func(f *apiFixture) { f.discovery.Issuer = "https://issuer.fixture.test" }},
		{"issuer fragment", func(f *apiFixture) { f.discovery.Issuer += "#" }},
		{"issuer equals audience", func(f *apiFixture) { f.discovery.Issuer = cfg.Federation.Audience }},
		{"foreign JWKS host", func(f *apiFixture) { f.discovery.JWKSURI = "https://external.fixture.test" + jwksPath }},
		{"alternate JWKS path", func(f *apiFixture) { f.discovery.JWKSURI += "/" }},
		{"JWKS redirect", func(f *apiFixture) { f.redirect = jwksPath }},
		{"discovery redirect", func(f *apiFixture) { f.redirect = discoveryPath }},
		{"rotating signing set", func(f *apiFixture) { f.keys.Keys = append(f.keys.Keys, f.keys.Keys[0]) }},
		{"wrong key algorithm", func(f *apiFixture) { f.keys.Keys[0].Algorithm = "ES256" }},
		{"wrong kid", func(f *apiFixture) {
			kid := f.keys.Keys[0].KeyID
			if kid[0] == 'x' {
				f.keys.Keys[0].KeyID = "y" + kid[1:]
			} else {
				f.keys.Keys[0].KeyID = "x" + kid[1:]
			}
		}},
		{"retired identity release", func(f *apiFixture) { f.config.Metadata.Annotations[releaseOwner] = ConfigMapName }},
		{"foreign owner of ConfigMap", func(f *apiFixture) { f.config.Metadata.Annotations[releaseOwner] = "other" }},
		{"ConfigMap with a controller owner", func(f *apiFixture) {
			f.config.Metadata.OwnerReferences = []json.RawMessage{json.RawMessage(`{"name":"other"}`)}
		}},
		{"unsealed data already present", func(f *apiFixture) { f.config.Data = map[string]string{"foreign": "value"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := fixtureAPI(t, cfg)
			tc.change(fixture)
			api := fixture.start(t)
			if err := api.publish(t.Context(), cfg); err == nil {
				t.Fatal("unsafe input was accepted")
			}
			_, calls := fixture.saved()
			if calls != 0 {
				t.Fatal("unsafe input reached the Kubernetes write")
			}
			fixture.mu.Lock()
			followed := slices.Contains(fixture.paths, "/redirected")
			fixture.mu.Unlock()
			if followed {
				t.Fatal("the Kubernetes client followed an HTTP redirect")
			}
		})
	}
}

func TestKindIdentityRecoversWithoutReplacingAConcurrentSeal(t *testing.T) {
	cfg := fixtureConfig()
	fixture := fixtureAPI(t, cfg)
	fixture.writeStatus = http.StatusConflict
	api := fixture.start(t)
	if err := api.publish(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	data, calls := fixture.saved()
	if calls != 1 || len(data) != 5 {
		t.Fatal("conflicting write was not resolved by reading the first seal")
	}
	fixture.mu.Lock()
	fixture.config.Data[intentDigest] = "wrong"
	fixture.mu.Unlock()
	if err := api.publish(t.Context(), cfg); err == nil {
		t.Fatal("tampered persisted digest was accepted")
	}
	if _, calls := fixture.saved(); calls != 1 {
		t.Fatal("the persisted intent was overwritten")
	}
}

func TestKindIdentityRejectsUnexpectedFederationSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Selection)
	}{
		{"module", func(s *Selection) { s.Module = "another-module" }},
		{"account", func(s *Selection) { s.AccountID = "acc0123456789abcdefg" }},
		{"service account", func(s *Selection) { s.ServiceAccountName = "another-controller" }},
		{"audience", func(s *Selection) { s.Audience = "https://other-api.fixture.test:9443" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig()
			for _, selected := range []*Selection{&cfg.Federation, &cfg.ACLFederation} {
				original := *selected
				tc.change(selected)
				if err := cfg.validate(); err == nil {
					t.Fatal("unexpected federation selection was accepted")
				}
				*selected = original
			}
		})
	}
}

func TestPlatformControllerReconcilesKanameFederation(t *testing.T) {
	cfg := fixtureConfig()
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*apiFixture)
		fail   bool
		writes int
	}{
		{"not installed", func(f *apiFixture) { f.absent = true }, false, 0},
		{"installed", func(f *apiFixture) {}, false, 1},
		{"lost response", func(f *apiFixture) { f.writeStatus = http.StatusGatewayTimeout }, false, 1},
		{"missing selection", func(f *apiFixture) { f.selection = nil }, true, 0},
		{"different chart", func(f *apiFixture) { f.selection.Metadata.Annotations[releaseOwner] = "other" }, true, 0},
		{"unsealed input", func(f *apiFixture) { f.selection.Immutable = false }, true, 0},
		{"replacement", func(f *apiFixture) { f.replacement = true }, true, 1},
		{"extra JSON field", func(f *apiFixture) { f.selection.Data["config.json"] = `{"other":true,` + string(body[1:]) }, true, 0},
		{"duplicate JSON field", func(f *apiFixture) { f.selection.Data["config.json"] = `{"version":1,` + string(body[1:]) }, true, 0},
		{"foreign API", func(f *apiFixture) {
			foreign := cfg
			foreign.APIEndpointIP = "192.0.2.30"
			raw, _ := json.Marshal(foreign)
			f.selection.Data["config.json"] = string(raw)
			f.discovery.JWKSURI = foreign.advertisedJWKS()
		}, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixtureAPI(t, cfg)
			source := f.config
			source.Metadata.Name += "-config"
			source.Metadata.UID = "selection-original"
			source.Metadata.Annotations = maps.Clone(f.config.Metadata.Annotations)
			source.Immutable = true
			source.Data = map[string]string{"config.json": string(body)}
			f.selection = &source
			tc.change(f)
			api := f.start(t)
			err := api.reconcileFederation(t.Context(), cfg.apiAuthority())
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected federation result: %v", err)
			}
			if !tc.fail {
				if err := api.reconcileFederation(t.Context(), cfg.apiAuthority()); err != nil {
					t.Fatalf("replay failed: %v", err)
				}
			}
			if _, count := f.saved(); count != tc.writes {
				t.Fatalf("got %d writes, want %d", count, tc.writes)
			}
		})
	}
}

func fixtureConfig() Config {
	return Config{Version: 1, APIServiceIP: "10.96.0.1", APIEndpointIP: "172.19.0.2", APIEndpointPort: 6443,
		Federation: Selection{Module: "iori-controller-installation", AccountID: "acc1a18042d81fb438d6", ServiceAccountName: "kacho-iori-controller",
			Audience: "https://iori-api-private.prt-iori.svc.cluster.local:9443"},
		ACLFederation: Selection{Module: "iori-acl-controller-installation", AccountID: "acc1a18042d81fb438d6",
			ServiceAccountName: "kacho-iori-acl-controller", Audience: "https://iori-api-projection.prt-iori.svc.cluster.local:11444"}}
}

type apiFixture struct {
	selection   *publishedConfigMap
	absent      bool
	replacement bool
	mu          sync.Mutex
	discovery   discovery
	keys        signingKeySet
	config      publishedConfigMap
	redirect    string
	writeStatus int
	writes      int
	paths       []string
}

func fixtureAPI(t *testing.T, cfg Config) *apiFixture {
	t.Helper()
	if err := cfg.validate(); err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	key, err := makeFixtureKey()
	if err != nil {
		t.Fatal(err)
	}
	return &apiFixture{
		discovery: discovery{Issuer: "https://kubernetes.default.svc.cluster.local", JWKSURI: cfg.advertisedJWKS()},
		keys:      signingKeySet{Keys: []signingJWK{key}},
		config: publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Metadata: configMetadata{
			Name: ConfigMapName, Namespace: Namespace, UID: "initial-uid", ResourceVersion: "42",
			Annotations: map[string]string{releaseOwner: kanameRelease, "meta.helm.sh/release-namespace": Namespace},
			Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
		}},
		writeStatus: http.StatusOK,
	}
}

var makeFixtureKey = sync.OnceValues(func() (signingJWK, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return signingJWK{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return signingJWK{}, err
	}
	hash := sha256.Sum256(der)
	return signingJWK{Type: "RSA", Algorithm: "RS256", Use: "sig", KeyID: base64.RawURLEncoding.EncodeToString(hash[:]),
		Modulus:  base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		Exponent: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}, nil
})

func (f *apiFixture) start(t *testing.T) *kubernetesAPI {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer projected-fixture-token" || r.URL.RawQuery != "" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if r.URL.Path == f.redirect {
			http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " /api/v1/namespaces/" + Namespace:
			if f.absent {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"prt-kaname","uid":"kaname-uid","resourceVersion":"11"},"status":{"phase":"Active"}}`))
		case http.MethodGet + " " + federationConfigPath:
			if f.selection == nil {
				http.NotFound(w, r)
				return
			}
			if f.replacement && f.writes > 0 {
				f.selection.Metadata.UID = "replacement"
			}
			_ = json.NewEncoder(w).Encode(f.selection)
		case http.MethodGet + " " + discoveryPath:
			_ = json.NewEncoder(w).Encode(f.discovery)
		case http.MethodGet + " " + jwksPath:
			if r.Header.Get("Accept") != "application/jwk-set+json, application/json" {
				http.Error(w, "Kubernetes only serves the JWKS media type", http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_ = json.NewEncoder(w).Encode(f.keys)
		case http.MethodGet + " " + ConfigMapPath:
			_ = json.NewEncoder(w).Encode(f.config)
		case http.MethodPatch + " " + ConfigMapPath:
			f.writes++
			var patch publishedConfigMap
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || !patch.Immutable ||
				patch.Metadata.ResourceVersion != f.config.Metadata.ResourceVersion || patch.Metadata.UID != f.config.Metadata.UID ||
				r.Header.Get("Content-Type") != "application/merge-patch+json" {
				t.Error("missing or invalid ConfigMap compare-and-swap")
				http.Error(w, "invalid patch", http.StatusBadRequest)
				return
			}
			f.config.Immutable, f.config.Data, f.config.Metadata.ResourceVersion = true, patch.Data, "43"
			w.WriteHeader(f.writeStatus)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := newAPIClient(roots, origin.Hostname())
	t.Cleanup(client.CloseIdleConnections)
	return &kubernetesAPI{client: client, origin: *origin, token: "projected-fixture-token"}
}

func (f *apiFixture) saved() (map[string]string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.config.Data), f.writes
}
