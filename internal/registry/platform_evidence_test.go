// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCheckWithPlatformEvidenceReadsOCI(t *testing.T) {
	for _, indexed := range []bool{false, true} {
		name := "manifest"
		if indexed {
			name = "index"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newOCIFixture(t)
			amdConfig, amdManifest := fixture.image("amd64", "", map[string]any{"Cmd": []string{"/bin/amd64"}})
			platforms := []string{"linux/amd64"}
			want := []PlatformEvidence{{
				OS: "linux", Architecture: "amd64", ManifestDigest: amdManifest, ConfigDigest: amdConfig,
			}}
			rootDigest, mediaType := amdManifest, imageManifestType
			paths := []string{ociTestPath("manifests", amdManifest), ociTestPath("blobs", amdConfig)}
			if indexed {
				armConfig, armManifest := fixture.image("arm64", "", map[string]any{"Cmd": []string{"/bin/arm64"}})
				rootDigest = fixture.index(fixture.platform(armManifest, "arm64", "v8"), fixture.platform(amdManifest, "amd64", ""))
				mediaType = imageIndexType
				platforms = append(platforms, "linux/arm64/v8")
				want = append(want, PlatformEvidence{
					OS: "linux", Architecture: "arm64", Variant: "v8", ManifestDigest: armManifest, ConfigDigest: armConfig,
				})
				paths = append([]string{ociTestPath("manifests", rootDigest)}, paths...)
				paths = append(paths, ociTestPath("manifests", armManifest), ociTestPath("blobs", armConfig))
			}

			configuration := ownerConfiguration()
			configuration.Profiles["initial"] = PlatformProfile{Platforms: platforms}
			configuration.Environments[testAddress] = OwnerScope{PlatformProfileID: "initial", Repositories: []string{testOCIRepo}}
			handler, err := NewOwner(configuration, fixture.backend)
			if err != nil {
				t.Fatal(err)
			}
			owner := servePlatformEvidenceOwner(t, handler)
			host := fixture.backend.Host()
			client := newClient(t, Config{
				InstallationID: configuration.InstallationID, Timeout: configuration.Timeout,
				Registries: map[string]RegistryConfig{host: owner}, Profiles: configuration.Profiles, DefaultProfileID: "initial",
			})
			env := testEnv()
			env.Platforms = platforms
			application := testApplication(host)
			reference := host + "/" + testOCIRepo + "@" + rootDigest
			application.Components[0].Image = reference
			failed, until, evidence, err := client.CheckWithPlatformEvidence(t.Context(), env, application)
			expected := []ManifestEvidence{{
				ComponentID: "alpha", ImageReference: reference, MediaType: mediaType, Platforms: want,
			}}
			if failed != "" || !until.IsZero() || err != nil || !reflect.DeepEqual(evidence, expected) {
				t.Fatalf("checked descriptors = %q, %s, %+v, %v, want %+v", failed, until, evidence, err, expected)
			}
			fixture.checkPaths(t, paths...)
		})
	}
}

func TestCheckWithPlatformEvidenceRequiresCompleteScope(t *testing.T) {
	primary := newOwner(t, "registry-one")
	secondary := newOwner(t, "registry-two")
	client := newClient(t, testConfig(primary, secondary))
	env := testEnv()
	application := testApplication("registry1.example", "registry2.example:5443")
	for _, tc := range []struct {
		name string
		edit func(*manifestReply)
		fail string
	}{
		{"foreign address", func(reply *manifestReply) { reply.Address.EnvironmentID = "foreign" }, ""},
		{"foreign registry", func(reply *manifestReply) { reply.RegistryID = "registry-one" }, ""},
		{"missing item", func(reply *manifestReply) { reply.Results = reply.Results[:0] }, ""},
		{"malformed descriptor", func(reply *manifestReply) { reply.Results[0].Platforms[0].ConfigDigest = "bad" }, ""},
		{"absent manifest", func(reply *manifestReply) {
			reply.Results[0] = manifestResult{ItemID: reply.Results[0].ItemID, Result: ociMismatch}
		}, "beta"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secondary.plan.Store(&responsePlan{edit: tc.edit})
			failed, until, evidence, err := client.CheckWithPlatformEvidence(t.Context(), env, application)
			if failed != tc.fail || !until.IsZero() || evidence != nil ||
				(tc.fail == "" && !errors.Is(err, ErrUnavailable)) || (tc.fail != "" && err != nil) {
				t.Fatalf("invalid batch leaked checked descriptors: %q, %s, %+v, %v", failed, until, evidence, err)
			}
		})
	}
	before := primary.calls.Load()
	application.Components[1].Image = "unapproved.example/team/image@" + requestedDigest
	failed, until, evidence, err := client.CheckWithPlatformEvidence(t.Context(), env, application)
	if failed != "beta" || !until.IsZero() || evidence != nil || err != nil || primary.calls.Load() != before {
		t.Fatalf("disallowed image reached the registry or returned descriptors: %q, %s, %+v, %v", failed, until, evidence, err)
	}
}

func TestCheckWithPlatformEvidenceUsesCurrentTrust(t *testing.T) {
	primary := newOwner(t, "registry-one")
	secondary := newOwner(t, "registry-two")
	cfg := testConfig(primary, secondary)
	policy := TrustedBuildPolicy{ID: "builder", Revision: "p1"}
	cfg.Profiles["initial"] = PlatformProfile{Platforms: []string{"linux/amd64"}, TrustedBuild: &policy, TrustedBuildDigest: childDigest}
	client := newClient(t, cfg)
	env := testEnv()
	env.TrustedBuild = store.TrustedBuildPolicy(policy)
	env.TrustedBuildPolicyDigest = childDigest
	application := testApplication("registry1.example", "registry2.example:5443")
	now := time.Now()
	earliest := now.Add(time.Minute)
	plan := func(expiry time.Time) *responsePlan {
		return &responsePlan{edit: func(reply *manifestReply) {
			reply.Results[0].Provenance = &provenance{
				PolicyID: policy.ID, PolicyRevision: policy.Revision, SubjectDigest: requestedDigest, Outcome: "verified",
				EvaluatedAt: stamp(now), AttestationDigest: statementDigest, UsableUntil: stamp(expiry),
			}
		}}
	}
	primary.plan.Store(plan(earliest))
	secondary.plan.Store(plan(earliest.Add(time.Minute)))
	failed, until, evidence, err := client.CheckWithPlatformEvidence(t.Context(), env, application)
	if failed != "" || err != nil || len(evidence) != 2 || !until.After(time.Now()) || until.UTC().After(earliest.UTC()) {
		t.Fatalf("current trust returned %q, %s, %+v, %v", failed, until, evidence, err)
	}
	for i, item := range evidence {
		decision := item.TrustedBuild
		if decision == nil || decision.Policy != policy || decision.PolicyDigest != childDigest || decision.SubjectDigest != requestedDigest ||
			decision.AttestationDigest != statementDigest || !decision.UsableUntil.After(now) {
			t.Fatalf("evidence for %q lost the verified decision: %+v", item.ComponentID, decision)
		}
		if i == 0 && !decision.UsableUntil.Equal(until) ||
			i == 1 && (!decision.UsableUntil.After(until) || decision.UsableUntil.UTC().After(earliest.Add(time.Minute).UTC())) {
			t.Fatalf("evidence for %q has inconsistent expiry: %s (batch minimum %s)", item.ComponentID, decision.UsableUntil, until)
		}
	}
	staleEnvironment := env
	staleEnvironment.TrustedBuildPolicyDigest = statementDigest
	primaryRequests, secondaryRequests := len(primary.requests), len(secondary.requests)
	if failed, until, err := client.CheckWithEvidence(t.Context(), staleEnvironment, application); failed != "" || !until.IsZero() ||
		!errors.Is(err, ErrUnavailable) || len(primary.requests) != primaryRequests || len(secondary.requests) != secondaryRequests {
		t.Fatalf("stale configured policy was accepted for a published Environment: %q, %s, %v", failed, until, err)
	}
	mismatched := plan(earliest.Add(time.Minute))
	original := mismatched.edit
	mismatched.edit = func(reply *manifestReply) {
		original(reply)
		reply.TrustedBuildDigest = statementDigest
	}
	secondary.plan.Store(mismatched)
	if failed, until, evidence, err = client.CheckWithPlatformEvidence(t.Context(), env, application); failed != "" || !until.IsZero() || evidence != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("policy fingerprint drift returned %q, %s, %+v, %v", failed, until, evidence, err)
	}
	secondary.plan.Store(plan(now.Add(-time.Second)))
	failed, until, evidence, err = client.CheckWithPlatformEvidence(t.Context(), env, application)
	if failed != "" || !until.IsZero() || evidence != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired trust returned %q, %s, %+v, %v", failed, until, evidence, err)
	}
}

func servePlatformEvidenceOwner(t *testing.T, handler http.Handler) RegistryConfig {
	t.Helper()
	const peerURI = "spiffe://registry.test/owner"
	uri, err := url.Parse(peerURI)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, URIs: []*url.URL{uri},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	caPair, ca := clientCA(t)
	certificate, _ := ownerClientCertificate(t, caPair, ca, ownerCaller)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: private}},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	return RegistryConfig{
		ID: "registry-one", Endpoint: server.URL + checkManifestPath, PeerURI: peerURI,
		TLSConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{certificate}},
	}
}
