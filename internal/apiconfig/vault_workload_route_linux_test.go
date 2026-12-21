// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/scopedplan"
	"github.com/PRO-Robotech/iori/internal/scopedprofile"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestVaultWorkloadRouteConfigurationSelectsExactServiceAccount(t *testing.T) {
	dir := protectedFixtureDir(t)
	const admitted = `"serviceAccountClients":{"federation-key":"service-account"}`
	const valid = `{
		"version":1,
		"installationId":"fixture",
		"timeout":"2s",
		"callerUri":"spiffe://fixture.test/delivery",
		"kaname":{"serviceAccountClients":{"federation-key":"service-account"}},
		"observation":{"serviceAccountId":"service-account","clientId":"federation-key"},
		"scopedObservation":{"slot":"slot-a"},
		"proof":{"profileId":"production"}
	}`
	for _, tc := range []struct {
		name    string
		raw     string
		allowed bool
	}{
		{"scoped workload shape", valid, true},
		{"scoped Pod Kubernetes reader", strings.Replace(valid, `"observation":{`, `"observation":{"kubernetes":{"tokenFile":"/private/token"},`, 1), false},
		{"scoped Pod audit path", strings.Replace(valid, `"observation":{`, `"observation":{"audit":{"path":"/private/audit.jsonl"},`, 1), false},
		{"scoped material Kubernetes reader", strings.Replace(valid, `"observation":{`, `"observation":{"material":{"kubernetes":{"readTokenFile":"/private/token"}},`, 1), false},
		{"legacy CRUD projection", strings.Replace(valid, `"proof":`, `"projection":{},"proof":`, 1), false},
		{"legacy CRUD body key", strings.Replace(valid, `"profileId":`, `"bodyKeyFile":"/private/key","profileId":`, 1), false},
		{"alternate Vault token", strings.Replace(valid, `"proof":`, `"vault":{"tokenFile":"/private/token"},"proof":`, 1), false},
		{"portal client", strings.Replace(valid, admitted, `"portalClientId":"portal",`+admitted, 1), false},
		{"extra OAuth client", strings.Replace(valid, admitted,
			`"serviceAccountClients":{"federation-key":"service-account","other-key":"service-account"}`, 1), false},
		{"wrong service account", strings.Replace(valid, admitted, `"serviceAccountClients":{"federation-key":"foreign"}`, 1), false},
		{"wrong client", strings.Replace(valid, admitted, `"serviceAccountClients":{"foreign":"service-account"}`, 1), false},
		{"duplicate timeout", strings.Replace(valid, `"timeout":"2s"`, `"timeout":"2s","timeout":"1s"`, 1), false},
		{"timeout outside the proof window", strings.Replace(valid, "2s", "4s", 1), false},
		{"no file setting selects a scoped callback", strings.Replace(valid, `"scopedObservation":{"slot":"slot-a"}`, `"scopedObservation":true`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, "vault-workload-route.json", []byte(tc.raw), 0600)
			_, err := loadVaultWorkloadRouteConfiguration(path)
			if (err == nil) != tc.allowed {
				t.Fatalf("configuration accepted = %t, expected %t: %v", err == nil, tc.allowed, err)
			}
		})
	}
}

func TestVaultWorkloadRouteConfigurationSelectsNativeObservation(t *testing.T) {
	dir := protectedFixtureDir(t)
	const observation = `"nativeObservation":{"workloadFenceConfigFile":"` + installedWorkloadFenceFile + `"}`
	const native = `{
		"version":1,
		"installationId":"fixture",
		"timeout":"2s",
		"callerUri":"spiffe://fixture.test/delivery",
		"vault":{"openBao":{"authMount":"jwt","role":"workload"}},
		"proof":{"clusterId":"cluster-1","profileId":"production",
			"profileDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		"kaname":{},
		` + observation + `
	}`
	for _, tc := range []struct {
		name    string
		raw     string
		allowed bool
	}{
		{"native mode", native, true},
		{"direct Kubernetes observation", strings.Replace(native, `"nativeObservation":{`,
			`"nativeObservation":{"kubernetes":{"readTokenFile":"/private/kube-token"},`, 1), false},
		{"missing controller source", strings.Replace(native, observation, `"nativeObservation":{}`, 1), false},
		{"foreign controller source", strings.Replace(native, installedWorkloadFenceFile, "/tmp/fence.json", 1), false},
		{"missing Plan profile digest", strings.Replace(native, "sha256:", "", 1), false},
		{"missing cluster", strings.Replace(native, `"cluster-1"`, `""`, 1), false},
		{"generic Vault", strings.Replace(native, `"openBao":{"authMount":"jwt","role":"workload"}`, "", 1), false},
		{"static service account", strings.Replace(native, `"kaname":{}`,
			`"kaname":{"serviceAccountClients":{"key":"account"}}`, 1), false},
		{"portal client", strings.Replace(native, `"kaname":{}`, `"kaname":{"portalClientId":"portal"}`, 1), false},
		{"static observation", strings.Replace(native, observation, `"observation":{"targetId":"target"},`+observation, 1), false},
		{"scoped remote observation", strings.Replace(native, observation, `"scopedObservation":{},`+observation, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, "native-vault-workload-route.json", []byte(tc.raw), 0600)
			_, err := loadVaultWorkloadRouteConfiguration(path)
			if (err == nil) != tc.allowed {
				t.Fatalf("configuration accepted = %t, expected %t: %v", err == nil, tc.allowed, err)
			}
		})
	}
}

func TestVaultWorkloadRoutePinsListenerAndProofTrust(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	callerURI := "spiffe://fixture.test/delivery"
	listener := effectTestCertificate(t, dir, ca, key, "workload-vault-route",
		"spiffe://fixture.test/vault/workload", x509.ExtKeyUsageServerAuth, 20)
	owner := effectTestCertificate(t, dir, ca, key, "delivery-owner", callerURI, x509.ExtKeyUsageClientAuth, 21)
	other := effectTestCertificate(t, dir, ca, key, "other-owner",
		"spiffe://fixture.test/other/delivery", x509.ExtKeyUsageClientAuth, 22)
	cfg := vaultWorkloadRouteConfiguration{
		InstallationID: "fixture", CallerURI: callerURI, Timeout: Duration(2 * time.Second),
		Listen:       ControllerListener{Address: ":8443", CertificateFile: listener.CertificateFile, KeyFile: listener.KeyFile, ClientCAFile: ca},
		KanameIssuer: "https://kaname.fixture.test",
		Kaname:       KanameAdmission{Audience: "vault:fixture"},
		Vault: vaultRouteUpstream{Origin: "https://vault.fixture.test", Namespace: "fixture/iori", KVMount: "kv-iori",
			CAFile: ca, ProfileDigest: "sha256:" + strings.Repeat("a", 64)},
		Proof: vaultWorkloadRouteProof{
			ProfileID: "production", Audience: "iori:workload-vault-route",
			Key: VaultRoleKey{Issuer: "fixture-delivery", KeyID: "workload-proof", PublicKey: vaultRouteTestPublicKey(0x33)},
		},
		Observation: protectedWorkloadObservation{Slot: effectSlot{ClusterID: "cluster-1"}},
	}
	server, err := cfg.listener()
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		!server.TLSConfig.SessionTicketsDisabled || server.TLSConfig.ClientCAs == nil ||
		!server.Protocols.HTTP1() || server.Protocols.HTTP2() || server.Protocols.UnencryptedHTTP2() ||
		server.MaxHeaderBytes < vaultpath.MaxTokenBytes+workloadgrant.MaxProofBytes || server.ReadTimeout != cfg.Timeout.Value() {
		t.Fatal("workload listener does not pin the expected TLS and proof transport")
	}
	dynamic := cfg
	dynamic.NativeObservation = &nativeVaultWorkloadObservation{}
	nativeListener, err := dynamic.listener()
	if err != nil || nativeListener.ReadHeaderTimeout != server.ReadHeaderTimeout ||
		nativeListener.ReadTimeout != vaultpath.NativeWorkloadTimeout+server.ReadHeaderTimeout ||
		nativeListener.WriteTimeout != nativeListener.ReadTimeout ||
		nativeListener.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || nativeListener.Protocols.HTTP2() {
		t.Fatal("native observer must fit the two signed phases on one bounded HTTP/1.1 mTLS connection")
	}
	for _, tc := range []struct {
		name       string
		cert, key  string
		verified   bool
		authorized bool
	}{
		{"installed owner", owner.CertificateFile, owner.KeyFile, true, true},
		{"different verified owner", other.CertificateFile, other.KeyFile, true, false},
		{"unverified owner", owner.CertificateFile, owner.KeyFile, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := loadKeyPair(tc.cert, tc.key)
			if err != nil {
				t.Fatal(err)
			}
			state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{pair.Leaf}, HandshakeComplete: true, Version: tls.VersionTLS13}
			if tc.verified {
				state.VerifiedChains = [][]*x509.Certificate{{pair.Leaf}}
			}
			if err := server.TLSConfig.VerifyConnection(state); (err == nil) != tc.authorized {
				t.Fatalf("listener accepted peer = %t, expected %t: %v", err == nil, tc.authorized, err)
			}
		})
	}

	endpoint := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace,
		KVMount: cfg.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	route, verifier, err := cfg.proofTrust()
	if err != nil || route.OpenBao != nil || route.Endpoint != endpoint || verifier.Endpoint() != endpoint || route.CallerURI != callerURI || route.RootCAs == nil {
		t.Fatalf("proof trust did not pin the workload route endpoint: %v", err)
	}
	observation, err := cfg.observationEndpoint(route.Endpoint)
	if err != nil || observation != endpoint {
		t.Fatalf("default observation did not match the guard: %+v, %v", observation, err)
	}
	login := vaultpath.OpenBaoInline{AuthMount: "jwt-iori", Role: "iori-workload"}
	cfg.Vault.OpenBao = &vaultRouteOpenBao{
		AuthMount: login.AuthMount, Role: login.Role,
		RevisionDigest: "sha256:" + strings.Repeat("b", 64),
	}
	cfg.Vault.ProfileDigest = vaultkv.OpenBaoProfileDigest(endpoint, cfg.Vault.OpenBao.AuthMount,
		cfg.Vault.OpenBao.Role, cfg.Vault.OpenBao.RevisionDigest)
	route, verifier, err = cfg.proofTrust()
	if err != nil || route.OpenBao == nil || *route.OpenBao != login || verifier.Endpoint() != endpoint {
		t.Fatalf("OpenBao did not retain the guarded workload endpoint and fixed login: %v", err)
	}
	cfg.Vault.OpenBao.AuthMount = "other-mount"
	if _, _, err := cfg.proofTrust(); err == nil {
		t.Fatal("Vault workload route accepted a different OpenBao mount under the same profile digest")
	}
	cfg.Vault.OpenBao.AuthMount = "jwt-iori"
	cfg.ObservationKVMount = "kv-primary"
	want := endpoint
	want.KVMount = cfg.ObservationKVMount
	observation, err = cfg.observationEndpoint(route.Endpoint)
	if err != nil || observation != want || verifier.Endpoint() != endpoint {
		t.Fatalf("canonical observation changed the effect mount: %+v, %v", observation, err)
	}
	native := cfg
	native.Observation = protectedWorkloadObservation{}
	native.NativeObservation = &nativeVaultWorkloadObservation{}
	native.Proof.ClusterID = "cluster-1"
	native.Proof.ProfileDigest = "sha256:" + strings.Repeat("d", 64)
	route, verifier, err = native.proofTrust()
	if err != nil || route.OpenBao == nil || *route.OpenBao != login || verifier.Endpoint() != endpoint {
		t.Fatalf("native plan profile changed the pinned OpenBao login: %v", err)
	}
	native.Proof.ProfileDigest = ""
	if _, _, err := native.proofTrust(); err == nil {
		t.Fatal("native proof accepted an absent Plan profile digest")
	}
	cfg.ObservationKVMount = "sys/unsafe"
	if _, err := cfg.observationEndpoint(route.Endpoint); err == nil {
		t.Fatal("accepted a non-KV observation mount")
	}
	cfg.Proof.Audience = cfg.Kaname.Audience
	if _, _, err := cfg.proofTrust(); err == nil {
		t.Fatal("workload operation proof accepted the Kaname Vault resource audience")
	}
}

func TestVaultWorkloadRouteRejectsDirectObservation(t *testing.T) {
	const legacy = `{
		"version":1,
		"installationId":"fixture",
		"timeout":"2s",
		"callerUri":"spiffe://fixture.test/delivery",
		"kaname":{"serviceAccountClients":{"federation-key":"service-account"}},
		"observation":{"serviceAccountId":"service-account","clientId":"federation-key",
			"kubernetes":{"tokenFile":"/opt/kube/read"},"material":{"kubernetes":{"readTokenFile":"/opt/kube/material"}}}
	}`
	for _, tc := range []struct {
		name, body, message string
	}{
		{"fixed Deployment", legacy, "observation has an unknown JSON property"},
		{"no observation source", strings.Replace(legacy, `,
			"kubernetes":{"tokenFile":"/opt/kube/read"},"material":{"kubernetes":{"readTokenFile":"/opt/kube/material"}}`, "", 1), "requires installed native or scoped observation"},
		{"fixed Job", strings.Replace(legacy, `"observation":{`, `"observation":{"job":{"ownerId":"job-owner"},`, 1),
			"observation has an unknown JSON property"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, protectedFixtureDir(t), "vault-workload-route.json", []byte(tc.body), 0600)
			server, release, err := OpenVaultWorkloadRoute(t.Context(), path)
			if server != nil || release != nil || err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("direct observation was not rejected before reading listener material: %v", err)
			}
		})
	}
}

func TestScopedVaultWorkloadRouteRequiresDriverAndDeploymentAtStartup(t *testing.T) {
	if server, release, err := OpenVaultWorkloadRouteWithScopedObserver(t.Context(), "", nil); server != nil || release != nil || err == nil ||
		!strings.Contains(err.Error(), "requires an observation driver") {
		t.Fatalf("missing scoped driver did not fail before configuration: %v", err)
	}
	path := writeFile(t, protectedFixtureDir(t), "job-vault-route.json", []byte(`{
		"version":1,
		"installationId":"fixture",
		"timeout":"2s",
		"callerUri":"spiffe://fixture.test/delivery",
		"kaname":{"serviceAccountClients":{"federation-key":"service-account"}},
		"observation":{"serviceAccountId":"service-account","clientId":"federation-key","job":{}}
	}`), 0600)
	observe := func(context.Context, workloadgrant.Request, string) (workloadfederation.ScopedGuardVerdict, error) {
		t.Fatal("scoped driver was called for a Job guard")
		return 0, nil
	}
	if server, release, err := OpenVaultWorkloadRouteWithScopedObserver(t.Context(), path, observe); server != nil || release != nil || err == nil ||
		!strings.Contains(err.Error(), "observation has an unknown JSON property") {
		t.Fatalf("fixed-slot Job was not rejected by the scoped configuration schema: %v", err)
	}
}

func TestRemoteVaultWorkloadRouteRequiresProfileAndCompleteReadback(t *testing.T) {
	const base = `{
		"version":1,
		"installationId":"fixture",
		"timeout":"2s",
		"callerUri":"spiffe://fixture.test/delivery",
		"kaname":{"serviceAccountClients":{"federation-key":"service-account"}},
		"observation":{"serviceAccountId":"service-account","clientId":"federation-key"}
	}`
	dir := protectedFixtureDir(t)
	plain := writeFile(t, dir, "base-route.json", []byte(base), 0400)
	configured := writeFile(t, dir, "remote-route.json", []byte(strings.Replace(base,
		`"observation":`, `"scopedObservation":{"slot":"slot-a"},"observation":`, 1)), 0400)
	if _, _, err := OpenVaultWorkloadRoute(t.Context(), configured); err == nil ||
		!strings.Contains(err.Error(), "both its installed profile and owner readback") {
		t.Fatalf("requested remote scope fell back to the ordinary route: %v", err)
	}
	if _, _, err := OpenVaultWorkloadRouteWithRemoteScopedReadback(t.Context(), configured, nil); err == nil ||
		!strings.Contains(err.Error(), "requires complete owner readback") {
		t.Fatalf("remote route started without its owner readback: %v", err)
	}
	readback := func(context.Context, workloadobservation.VerifiedGuardOpenings, workloadobservation.GuardOpenings, workloadgrant.Request,
		string, *scopedplan.Readback, scopedprofile.Result, workloadobservation.ObservationOutcome,
	) (
		*workloadfederation.DeliveryApproval, []workloadobservation.ObservationOutcome, error,
	) {
		t.Fatal("incomplete remote configuration called owner readback")
		return nil, nil, nil
	}
	if _, _, err := OpenVaultWorkloadRouteWithRemoteScopedReadback(t.Context(), plain, readback); err == nil ||
		!strings.Contains(err.Error(), "both its installed profile and owner readback") {
		t.Fatalf("remote route started without its installed profile: %v", err)
	}
}
