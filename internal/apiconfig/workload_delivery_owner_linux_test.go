//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestWorkloadDeliveryOwnerConfigurationPinsAuthorityAndMounts(t *testing.T) {
	dir := protectedFixtureDir(t)
	const jobIssuance = `"jobIssuance":{"database":{"dsnFile":"/opt/job-issuance/dsn","caFile":"/opt/job-issuance/database.pem"},
		"wal":{"owner":{"origin":"https://wal.test","peerUri":"spiffe://test/wal/owner"},"timeout":"2s"}},`
	const jobScope = `"observation":{"targetId":"job-target","job":{"ownerId":"job-owner","controllerId":"job-controller"},`
	const valid = `{
		"version":1,"installationId":"installation-a","timeout":"2s",
		"kanameIssuer":"https://kaname.test","kanameTokenCaFile":"/opt/cas/token.pem",
		"kaname":{"audience":"https://vault.test","serviceAccountClients":{"client-a":"sa-a"},"timeout":"2s"},
		"profileId":"profile-a","profileDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"tokenReview":{"issuer":"https://cluster.test","credentialFile":"/opt/kube/review"},
		"observation":{"slot":{"clusterId":"cluster-a"},"serviceAccountId":"sa-a","clientId":"client-a",
			"kubernetes":{"tokenFile":"/opt/kube/read"},"material":{"kubernetes":{"readTokenFile":"/opt/kube/material"}}},
		"observationVault":{"origin":"https://vault.test","namespace":"team/iori","kvMount":"iori-kv"},
		"routes":[{"kvMount":"iori-kv","guard":{"origin":"https://guard-a.test","peerUri":"spiffe://test/guard/a"},
			"proofAudience":"iori:guard:a","signer":{"issuer":"delivery-a","keyId":"proof-a","seedFile":"/opt/keys/guard-a"}}]
	}`
	for _, tc := range []struct {
		name     string
		from, to string
		valid    bool
	}{
		{name: "installed route", valid: true},
		{name: "separate Job issuance store", from: `"observation":{`, to: jobIssuance + jobScope, valid: true},
		{name: "Job cannot select an uninstalled database Guard", from: `"observation":{`, to: `"jobDatabaseMount":"iori-d5-kv",` + jobIssuance + jobScope},
		{name: "Job cannot omit issuance journal", from: `"observation":{`, to: jobScope},
		{name: "Deployment cannot install Job issuance", from: `"observation":{`, to: jobIssuance + `"observation":{`},
		{name: "Job issuance requires WAL trust", from: `"observation":{`, to: strings.Replace(jobIssuance, "spiffe://test/wal/owner", "", 1) + jobScope},
		{name: "unknown additional credential", from: `"tokenReview":{`, to: `"tokenReview":{"vaultTokenFile":"/opt/token",`},
		{name: "duplicate scope", from: `"profileId":"profile-a"`, to: `"profileId":"profile-a","profileId":"profile-a"`},
		{name: "unbounded owner read", from: `"timeout":"2s"`, to: `"timeout":"4s"`},
		{name: "Kaname portal admission", from: `"kaname":{`, to: `"kaname":{"portalClientId":"portal",`},
		{name: "wrong federation client mapping", from: `"client-a":"sa-a"`, to: `"client-a":"sa-b"`},
		{name: "extra federation client", from: `"client-a":"sa-a"`, to: `"client-a":"sa-a","client-b":"sa-a"`},
		{name: "TokenReview shares observation file", from: `/opt/kube/review`, to: `/opt/kube/read`},
		{name: "TokenReview shares material reader file", from: `/opt/kube/review`, to: `/opt/kube/material`},
		{name: "unguarded primary mount", from: `"routes":[{"kvMount":"iori-kv"`, to: `"routes":[{"kvMount":"other"`},
		{name: "guard points directly to Vault", from: `https://guard-a.test`, to: `https://vault.test`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := valid
			if tc.from != "" {
				body = strings.Replace(valid, tc.from, tc.to, 1)
			}
			path := writeFile(t, dir, "delivery.json", []byte(body), 0600)
			_, err := loadWorkloadDeliveryOwnerConfiguration(path)
			if (err == nil) != tc.valid {
				t.Fatalf("configuration admitted = %t, error = %v", err == nil, err)
			}
		})
	}
}

func TestWorkloadDeliveryOwnerPodListenerUsesServerOnlyTLS13(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	identity := effectTestCertificate(t, dir, ca, caKey, "delivery-listener",
		"spiffe://fixture.test/delivery/listener", x509.ExtKeyUsageServerAuth, 21)
	cfg := workloadDeliveryOwnerConfiguration{Listen: HTTPSListener{Address: ":8443", CertificateFile: identity.CertificateFile, KeyFile: identity.KeyFile}}
	server, err := cfg.listener()
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.ClientAuth != tls.NoClientCert ||
		server.TLSConfig.ClientCAs != nil || !server.TLSConfig.SessionTicketsDisabled ||
		!server.Protocols.HTTP1() || server.Protocols.HTTP2() || server.Protocols.UnencryptedHTTP2() ||
		server.MaxHeaderBytes != 8<<10 || server.ReadHeaderTimeout <= 0 || server.ReadTimeout != workloaddelivery.MaxPrepareDuration ||
		server.WriteTimeout != workloaddelivery.MaxPrepareDuration+2*time.Second {
		t.Fatal("unexpected workload delivery listener bounds")
	}
	cfg.NativeObservation = &nativeVaultWorkloadObservation{}
	native, err := cfg.listener()
	if err != nil || native.ReadTimeout != server.ReadTimeout || native.WriteTimeout != workloaddelivery.MaxDeploymentPrepareDuration+2*time.Second {
		t.Fatal("native delivery must budget both approvals without extending the request body deadline")
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 0 {
			t.Error("delivery listener requested a client certificate")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	listener := effectTestListener(t)
	effectTestServe(t, server, listener)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: version, MaxVersion: version}}
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		response, err := client.Get("https://" + listener.Addr().String())
		if response != nil {
			_ = response.Body.Close()
		}
		transport.CloseIdleConnections()
		if version == tls.VersionTLS13 && (err != nil || response == nil || response.StatusCode != http.StatusNoContent) {
			t.Fatalf("Pod TLS 1.3 failed without a client certificate: %v", err)
		}
		if version == tls.VersionTLS12 && err == nil {
			t.Fatal("Pod TLS 1.2 was accepted")
		}
	}
}

func TestWorkloadDeliveryOwnerRoutesPinMountAndSeparateClientIdentity(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	clientA := effectTestCertificate(t, dir, ca, caKey, "dispatch-a", "spiffe://fixture.test/delivery/dispatch-a", x509.ExtKeyUsageClientAuth, 31)
	clientB := effectTestCertificate(t, dir, ca, caKey, "dispatch-b", "spiffe://fixture.test/delivery/dispatch-b", x509.ExtKeyUsageClientAuth, 32)
	keyA := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	signingKeyA := writeFile(t, dir, "tls.key", signingKeyPEM(t, keyA), 0600)
	seedB := writeFile(t, dir, "seed-b", bytes.Repeat([]byte{2}, ed25519.SeedSize), 0600)
	cfg := workloadDeliveryOwnerConfiguration{InstallationID: "installation-a", ProfileID: "profile-a",
		ProfileDigest: "sha256:" + strings.Repeat("a", 64), KanameIssuer: "https://kaname.test", Kaname: KanameAdmission{Audience: "https://vault.test"},
		Observation:      protectedWorkloadObservation{Slot: effectSlot{ClusterID: "cluster-a"}},
		ObservationVault: workloadDeliveryVault{Origin: "https://vault.test", Namespace: "team/iori", KVMount: "iori-kv"},
		Routes: []workloadDeliveryGuardRoute{
			{KVMount: "iori-kv", Guard: ReadOwner{Origin: "https://guard-a.test", PeerURI: "spiffe://fixture.test/guard/a", TLS: clientA},
				ProofAudience: "iori:guard:a", Signer: effectSigner{Issuer: "delivery-a", KeyID: "proof-a", SeedFile: signingKeyA}},
			{KVMount: "database", Guard: ReadOwner{Origin: "https://guard-b.test", PeerURI: "spiffe://fixture.test/guard/b", TLS: clientB},
				ProofAudience: "iori:guard:b", Signer: effectSigner{Issuer: "delivery-b", KeyID: "proof-b", SeedFile: seedB}},
		}}
	if err := cfg.validateRoutes(); err != nil {
		t.Fatal(err)
	}
	routes, peers, identities, err := cfg.openRoutes(time.Second)
	if err != nil || len(routes) != 2 {
		t.Fatalf("could not load both mount routes: %v", err)
	}
	for i, route := range routes {
		want := vaultkv.Endpoint{Origin: "https://vault.test", Namespace: "team/iori", KVMount: cfg.Routes[i].KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
		if route.Client.Endpoint() != want || route.Signer.Endpoint() != want {
			t.Fatal("route lost its installed Vault scope")
		}
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		t.Fatal(err)
	}
	t.Run("database uses the same receiver and identity", func(t *testing.T) {
		native := cfg
		native.NativeObservation = &nativeVaultWorkloadObservation{DatabaseMounts: []string{"iori-d5-kv"}}
		native.ClusterID = "cluster-a"
		native.ObservationVault.Namespace = ""
		if native.validateRoutes() == nil {
			t.Fatal("accepted an independent database receiver")
		}
		native.Routes = cfg.Routes[:1]
		if err := native.validateRoutes(); err != nil {
			t.Fatal(err)
		}
		routes, peers, identities, err := native.openRoutes(time.Second)
		if err != nil || len(routes) != 2 || len(peers) != 1 || len(identities) != 1 || peers[0] != native.Routes[0].Guard.PeerURI {
			t.Fatalf("unexpected number of physical receivers or identities for two logical routes: %v", err)
		}
		for i, mount := range []string{"iori-kv", "iori-d5-kv"} {
			want := native.ObservationVault.endpoint(mount)
			if routes[i].Database != (i == 1) || routes[i].Client.Endpoint() != want || routes[i].Signer.Endpoint() != want {
				t.Fatalf("incorrect data route for mount %s", mount)
			}
		}
		for _, mounts := range [][]string{{"iori-kv"}, {"iori-d5-kv", "other"}, {"../other"}} {
			native.NativeObservation.DatabaseMounts = mounts
			if native.validateRoutes() == nil {
				t.Fatalf("accepted invalid database mounts %v", mounts)
			}
		}
		native.NativeObservation.DatabaseMounts = []string{"iori-d5-kv"}
		native.ObservationVault.Namespace = "team/iori"
		if native.validateRoutes() == nil {
			t.Fatal("accepted a non-root primary namespace")
		}
	})
	cfg.Routes[1].Guard.TLS = clientA
	_, peers, identities, err = cfg.openRoutes(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if separateVaultRouteIdentities(peers, identities) == nil {
		t.Fatal("accepted a dispatch certificate shared by two guard routes")
	}
	cfg.Routes[1].Guard.Origin = cfg.Routes[0].Guard.Origin
	if cfg.validateRoutes() == nil {
		t.Fatal("accepted two route mounts on the same guard origin")
	}
}

func TestWorkloadMountHandlerPreservesSignedRequest(t *testing.T) {
	for uri, want := range map[string]string{
		"/v1/iori-d5-kv/data/app?version=1":       "database",
		"/v1/iori-kv/data/app?version=1":          "primary",
		"/v1/iori-d5-kv/data//x/../app?version=1": "database",
		"/v1/iori-d5-kv/data/app%2Fkey?version=1": "database",
		"/v1/iori-d5-kv/data-extra/app":           "primary",
		"/v1/iori-d5-kv-2/data/app":               "primary",
	} {
		var called string
		receiver := func(role string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				called = role
				if r.RequestURI != uri || r.URL.RequestURI() != uri {
					t.Fatal("signed URI was rewritten before verification")
				}
				w.WriteHeader(http.StatusForbidden)
			}
		}
		w := httptest.NewRecorder()
		handler := workloadMountHandler{primary: receiver("primary"), database: receiver("database"), prefix: "/v1/iori-d5-kv/data/"}
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, uri, nil))
		if called != want || w.Code != http.StatusForbidden || w.Header().Get("Location") != "" {
			t.Fatalf("routing before signature verification changed %q: receiver %s, response %d", uri, called, w.Code)
		}
	}
}

func TestWorkloadDeliveryOwnerTokenReviewChecksRotatingCredentialSeparation(t *testing.T) {
	dir := protectedFixtureDir(t)
	review := writeFile(t, dir, "review", []byte("review-fixture\n"), 0600)
	observe := writeFile(t, dir, "observe", []byte("observe-fixture"), 0600)
	material := writeFile(t, dir, "material", []byte("material-fixture"), 0600)
	credential := distinctWorkloadReviewCredential(review, observe, material)
	if got, err := credential(t.Context()); err != nil || got != "review-fixture" {
		t.Fatal("dedicated review credential could not be read")
	}
	writeFile(t, dir, "material", []byte("review-fixture"), 0600)
	if got, err := credential(t.Context()); got != "" || err == nil || strings.Contains(err.Error(), "review-fixture") {
		t.Fatal("shared review credential was accepted or exposed")
	}
}

func TestWorkloadDeliveryNativeTokenReviewSeparateFromController(t *testing.T) {
	const delivery = "/var/run/iori/workload-delivery-owner/"
	review := workloadDeliveryTokenReview{Origin: "https://172.19.0.2:6443", Issuer: "https://kubernetes.default.svc.cluster.local",
		CAFile: delivery + "kube-ca.crt", CredentialFile: delivery + "kube-token"}
	obs := nativeVaultWorkloadObservation{WorkloadFenceConfigFile: installedWorkloadFenceFile}
	if !review.validForNative(&obs) {
		t.Fatal("installed reviewer rejected")
	}
	for _, tc := range []struct {
		name   string
		change func(*workloadDeliveryTokenReview, *nativeVaultWorkloadObservation)
	}{
		{"missing issuer", func(r *workloadDeliveryTokenReview, _ *nativeVaultWorkloadObservation) { r.Issuer = "" }},
		{"unsecured endpoint", func(r *workloadDeliveryTokenReview, _ *nativeVaultWorkloadObservation) { r.Origin = "http://api.test" }},
		{"missing CA", func(r *workloadDeliveryTokenReview, _ *nativeVaultWorkloadObservation) { r.CAFile = "" }},
		{"mixed modes", func(r *workloadDeliveryTokenReview, _ *nativeVaultWorkloadObservation) { r.LocalController = true }},
		{"guard token", func(r *workloadDeliveryTokenReview, _ *nativeVaultWorkloadObservation) {
			r.CredentialFile = "/var/run/iori/vault-workload-route/kube-token"
		}},
		{"fallback reader", func(_ *workloadDeliveryTokenReview, o *nativeVaultWorkloadObservation) {
			o.Kubernetes.ReadTokenFile = delivery + "kube-token"
		}},
		{"removed controller", func(_ *workloadDeliveryTokenReview, o *nativeVaultWorkloadObservation) {
			o.WorkloadFenceConfigFile = ""
		}},
		{"different controller", func(_ *workloadDeliveryTokenReview, o *nativeVaultWorkloadObservation) {
			o.WorkloadFenceConfigFile = "/opt/other/config.json"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, o := review, obs
			tc.change(&r, &o)
			if r.validForNative(&o) {
				t.Fatal("accepted mismatched credentials")
			}
		})
	}
}

func TestWorkloadDeliveryLocalTokenReviewRequiresCredentialFreeProfile(t *testing.T) {
	const local = `{"issuer":"https://kubernetes.default.svc.cluster.local","localController":true}`
	obs := nativeVaultWorkloadObservation{WorkloadFenceConfigFile: installedWorkloadFenceFile}
	var review workloadDeliveryTokenReview
	if err := decodeStrictJSON([]byte(local), &review, "TokenReview"); err != nil || !review.validForNative(&obs) {
		t.Fatalf("credential-free profile rejected: %v", err)
	}
	for _, field := range []string{`"credentialFile":""`, `"origin":""`, `"caFile":""`} {
		if err := decodeStrictJSON([]byte(strings.TrimSuffix(local, "}")+","+field+"}"), &review, "TokenReview"); err == nil {
			t.Errorf("local profile accepted explicit direct field %s", field)
		}
	}
	obs.WorkloadFenceConfigFile = ""
	if review.validForNative(&obs) {
		t.Error("local review without an installed workload observation controller")
	}
}

func TestWorkloadDeliveryNativeRejectsMixedTokenReviewModes(t *testing.T) {
	for _, local := range []bool{true, false} {
		cfg := workloadDeliveryOwnerConfiguration{TokenReview: workloadDeliveryTokenReview{LocalController: local}}
		obs := nativeWorkloadObservation{workloadFacts: &workloadObservationClient{local: !local}}
		if _, _, err := cfg.openNativeTokenReview(t.Context(), &obs, time.Second); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("review mode local=%t accepted a mismatched observation controller: %v", local, err)
		}
	}
}
