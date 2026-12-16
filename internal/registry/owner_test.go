// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

const ownerCaller = "spiffe://iam.test/installation/iori-api"

type ownerBackendFixture struct {
	check func(context.Context, manifestItem, PlatformProfile) manifestResult
}

func (b ownerBackendFixture) Host() string { return "registry1.example" }

func (b ownerBackendFixture) Check(ctx context.Context, item manifestItem, profile PlatformProfile) manifestResult {
	return b.check(ctx, item, profile)
}

func TestManifestOwnerCorrelatesScopedResults(t *testing.T) {
	backend := ownerBackendFixture{check: func(ctx context.Context, item manifestItem, profile PlatformProfile) manifestResult {
		if _, bounded := ctx.Deadline(); !bounded || !slices.Equal(profile.Platforms, []string{"linux/amd64"}) {
			t.Fatal("OCI read lost the batch deadline or platform profile")
		}
		if item.ItemID == "two" {
			if item.Command != nil || item.Args != nil {
				t.Fatal("omitted launch fields became overrides")
			}
			return manifestResult{ItemID: item.ItemID, Result: "missing_or_mismatch"}
		}
		if item.Command == nil || !slices.Equal(item.Command.Values, []string{"/entry"}) ||
			item.Args == nil || item.Args.Values == nil || len(item.Args.Values) != 0 {
			t.Fatal("explicit command and empty argument override did not reach the OCI reader")
		}
		return manifestResult{
			ItemID: item.ItemID, Result: "confirmed", Digest: pointer(item.Digest),
			MediaType: pointer(imageManifestType), MeasuredAt: pointer(stamp(time.Now())),
			Platforms: []platformResult{{OS: "linux", Architecture: "amd64", Variant: pointer(""),
				ManifestDigest: item.Digest, ConfigDigest: configDigest, ArgvValid: true}},
		}
	}}
	configuration := ownerConfiguration()
	handler, err := newManifestOwner(configuration, backend)
	if err != nil {
		t.Fatal(err)
	}
	configuration.Environments[testAddress].Repositories[0] = "unrelated/image"
	configuration.Profiles["initial"].Platforms[0] = "linux/arm64"
	request := ownerManifestRequest()
	request.Items[0].Command = &stringValues{Values: []string{"/entry"}}
	request.Items[0].Args = &stringValues{Values: []string{}}
	request.Items = append(request.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: "team/image", Digest: requestedDigest})
	w := serveManifestOwner(t, handler, ownerRequestJSON(t, request), ownerVerifiedTLS(t, ownerCaller))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("manifest owner returned %d with headers %v", w.Code, w.Header())
	}
	response, err := decodeReply(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	missing := make(map[string]bool)
	now := time.Now()
	if _, err := validateReply(request, response, PlatformProfile{Platforms: []string{"linux/amd64"}}, missing, now, now, nil); err != nil ||
		len(missing) != 1 || !missing["beta"] {
		t.Fatalf("scoped response lost exact correlation or missing result: %v, %v", missing, err)
	}
}

func TestManifestOwnerVerifiesTrustedIndexAndPlatform(t *testing.T) {
	fixture := newOCIFixture(t)
	_, amd := fixture.image("amd64", "", map[string]any{"Cmd": []string{"/bin/amd64"}})
	_, arm := fixture.image("arm64", "", map[string]any{"Cmd": []string{"/bin/arm64"}})
	index := fixture.index(fixture.platform(amd, "amd64", ""), fixture.platform(arm, "arm64", "v8"))
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := AttestationPolicy{
		SourceURI: "git+https://git.example/team/source.git", BuilderID: "https://ci.example/builders/deploy",
		BuildType: "https://ci.example/build-types/oci/v1", KeyID: "builder-key", Key: publicKey,
		ExternalParameters: json.RawMessage(`{"target":"deploy"}`), UsableFor: 3 * time.Second,
		RequirePlatformAttestations: true,
	}
	repository := fixture.backend.Host() + "/" + testOCIRepo
	proofs := map[string][]byte{}
	for _, digest := range []string{index, amd, arm} {
		proofs[digest] = signedOwnerAttestation(t, policy, signingKey, repository, digest)
	}
	wrongSubject := signedOwnerAttestation(t, policy, signingKey, repository, amd)
	policyID := TrustedBuildPolicy{ID: "deployment", Revision: "p1"}
	fingerprint, err := TrustedBuildPolicyDigest(policyID, policy)
	if err != nil {
		t.Fatal(err)
	}
	request := ownerManifestRequest()
	request.TrustedBuildDigest = fingerprint
	request.TrustedBuild = &policyID
	request.Items[0].Repository, request.Items[0].Digest = testOCIRepo, index
	for _, scenario := range []struct {
		name           string
		replacement    []byte
		newRevision    bool
		wrongDigest    bool
		wantHTTP       int
		wantResult     string
		wantProofReads []string
	}{
		{"installed revision changed and would deny the proof", wrongSubject, true, false, 503, "", nil},
		{"request fingerprint does not match the installed policy", nil, false, true, 503, "", nil},
		{"signed index and both children", proofs[arm], false, false, 200, ociConfirmed, []string{index, amd, arm}},
		{"exact child evidence unavailable", nil, false, false, 503, "", []string{index, amd, arm}},
		{"child proof for a different image", wrongSubject, false, false, 200, ociMismatch, []string{index, amd, arm}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			configuration := ownerConfiguration()
			profile := PlatformProfile{Platforms: []string{"linux/amd64", "linux/arm64/v8"}, TrustedBuild: &policyID, TrustedBuildDigest: fingerprint}
			if scenario.newRevision {
				revised := policyID
				revised.Revision = "p2"
				profile.TrustedBuild = &revised
				var err error
				profile.TrustedBuildDigest, err = TrustedBuildPolicyDigest(revised, policy)
				if err != nil {
					t.Fatal(err)
				}
			}
			configuration.Profiles[request.PlatformProfileID] = profile
			configuration.Environments[testAddress] = OwnerScope{PlatformProfileID: request.PlatformProfileID, Repositories: []string{testOCIRepo}}
			var reads []string
			configuration.Attestations = map[TrustedBuildPolicy]OwnerAttestationPolicy{
				*profile.TrustedBuild: {AttestationPolicy: policy, ReadEnvelope: func(ctx context.Context, subject, digest string) ([]byte, error) {
					if _, bounded := ctx.Deadline(); !bounded || subject != repository {
						t.Fatal("attestation read lost the request deadline or digest repository")
					}
					reads = append(reads, digest)
					if digest == arm {
						if scenario.replacement == nil {
							return nil, errors.New("attestation source unavailable")
						}
						return scenario.replacement, nil
					}
					return proofs[digest], nil
				}},
			}
			if scenario.wrongDigest {
				installed := configuration.Attestations[*profile.TrustedBuild]
				installed.RequirePlatformAttestations = false
				configuration.Attestations[*profile.TrustedBuild] = installed
				if _, err := NewOwner(configuration, fixture.backend); err == nil {
					t.Fatal("owner accepted different trust rules under the pinned policy fingerprint")
				}
				installed.RequirePlatformAttestations = true
				configuration.Attestations[*profile.TrustedBuild] = installed
			}
			handler, err := NewOwner(configuration, fixture.backend)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			sent := request
			if scenario.wrongDigest {
				sent.TrustedBuildDigest = buildDigest
			}
			w := serveManifestOwner(t, handler, ownerRequestJSON(t, sent), ownerVerifiedTLS(t, ownerCaller))
			if w.Code != scenario.wantHTTP || !slices.Equal(reads, scenario.wantProofReads) {
				t.Fatalf("got HTTP %d and %d evidence reads, want HTTP %d and %d", w.Code, len(reads), scenario.wantHTTP, len(scenario.wantProofReads))
			}
			if scenario.wrongDigest {
				sent.TrustedBuildDigest = ""
				unpinned := serveManifestOwner(t, handler, ownerRequestJSON(t, sent), ownerVerifiedTLS(t, ownerCaller))
				if unpinned.Code != http.StatusServiceUnavailable || len(reads) != 0 {
					t.Fatal("pinned profile accepted a request without the fingerprint")
				}
			}
			if scenario.newRevision || scenario.wrongDigest {
				fixture.checkPaths(t)
			}
			if scenario.wantHTTP != http.StatusOK {
				return
			}
			reply, err := decodeReply(w.Body.Bytes())
			if err != nil || len(reply.Results) != 1 || reply.Results[0].Result != scenario.wantResult {
				t.Fatalf("unexpected manifest outcome: %v", err)
			}
			until, err := validateReply(request, reply, profile, make(map[string]bool), started, time.Now(), nil)
			if err != nil || until.IsZero() != (scenario.wantResult == ociMismatch) {
				t.Fatalf("unexpected trusted-build response validity: %v", err)
			}
		})
	}
}

func signedOwnerAttestation(t *testing.T, policy AttestationPolicy, signingKey ed25519.PrivateKey, repository, digest string) []byte {
	t.Helper()
	statement, err := json.Marshal(map[string]any{
		"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
		"subject": []any{map[string]any{"name": repository, "digest": map[string]string{"sha256": strings.TrimPrefix(digest, "sha256:")}}},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": policy.BuildType, "externalParameters": policy.ExternalParameters,
				"resolvedDependencies": []any{map[string]any{"uri": policy.SourceURI, "digest": map[string]string{"gitCommit": strings.Repeat("a", 40)}}},
			},
			"runDetails": map[string]any{"builder": map[string]string{"id": policy.BuilderID}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const payloadType = "application/vnd.in-toto+json"
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(statement), statement))
	envelope, err := json.Marshal(map[string]any{
		"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(statement),
		"signatures": []map[string]string{{"keyid": policy.KeyID, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(signingKey, pae))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func TestManifestOwnerRejectsUntrustedRequestsBeforeOCI(t *testing.T) {
	backend := ownerBackendFixture{check: func(context.Context, manifestItem, PlatformProfile) manifestResult {
		t.Fatal("rejected request reached the OCI reader")
		return manifestResult{}
	}}
	configuration := ownerConfiguration()
	policy := &TrustedBuildPolicy{ID: "policy", Revision: "r1"}
	configuration.Profiles["initial"] = PlatformProfile{Platforms: []string{"linux/amd64"}, TrustedBuild: policy}
	handler, err := newManifestOwner(configuration, backend)
	if err != nil {
		t.Fatal(err)
	}
	request := ownerManifestRequest()
	request.TrustedBuild = policy
	valid := ownerRequestJSON(t, request)
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		name, body string
		peer       *tls.ConnectionState
		want       int
	}{
		{"no TLS", valid, nil, http.StatusForbidden},
		{"unverified TLS", valid, &tls.ConnectionState{PeerCertificates: verified.PeerCertificates}, http.StatusForbidden},
		{"wrong URI", valid, ownerVerifiedTLS(t, "spiffe://iam.test/installation/other"), http.StatusForbidden},
		{"multiple URI SANs", valid, ownerVerifiedTLS(t, ownerCaller, "spiffe://iam.test/installation/other"), http.StatusForbidden},
		{"unknown installation", strings.Replace(valid, "install-1", "install-2", 1), verified, http.StatusForbidden},
		{"unknown registry", strings.Replace(valid, "registry-one", "registry-two", 1), verified, http.StatusForbidden},
		{"unknown profile", strings.Replace(valid, "initial", "other", 1), verified, http.StatusForbidden},
		{"wrong environment", strings.Replace(valid, testAddress.EnvironmentID, "other-environment", 1), verified, http.StatusForbidden},
		{"new repository", strings.Replace(valid, "team/image", "team/image-other", 1), verified, http.StatusForbidden},
		{"duplicate property", strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), verified, http.StatusBadRequest},
		{"case alias", strings.Replace(valid, `"requestId"`, `"requestID"`, 1), verified, http.StatusBadRequest},
		{"policy only", strings.Replace(valid, `,"policyRevision":"r1"`, "", 1), verified, http.StatusBadRequest},
		{"revision only", strings.Replace(valid, `"policyId":"policy",`, "", 1), verified, http.StatusBadRequest},
		{"null policy", strings.Replace(valid, `"trustedBuild":{"policyId":"policy","policyRevision":"r1"}`, `"trustedBuild":null`, 1), verified, http.StatusBadRequest},
		{"duplicate revision", strings.Replace(valid, `"policyRevision":"r1"`, `"policyRevision":"r1","policyRevision":"r1"`, 1), verified, http.StatusBadRequest},
		{"case alias in policy", strings.Replace(valid, `"policyId"`, `"policyID"`, 1), verified, http.StatusBadRequest},
		{"invalid revision", strings.Replace(valid, `"policyRevision":"r1"`, `"policyRevision":" r1"`, 1), verified, http.StatusBadRequest},
		{"null args", strings.Replace(valid, `"digest":`, `"args":null,"digest":`, 1), verified, http.StatusBadRequest},
		{"trailing document", valid + " {}", verified, http.StatusBadRequest},
		{"oversize", strings.Repeat(" ", maxRequestBody+1), verified, http.StatusRequestEntityTooLarge},
		{"no trusted-build verifier", valid, verified, http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := serveManifestOwner(t, handler, test.body, test.peer)
			if w.Code != test.want {
				t.Fatalf("manifest owner returned %d, want %d", w.Code, test.want)
			}
		})
	}
}

func TestManifestOwnerProjectScopes(t *testing.T) {
	var reads int
	backend := ownerBackendFixture{check: func(_ context.Context, item manifestItem, _ PlatformProfile) manifestResult {
		reads++
		return manifestResult{ItemID: item.ItemID, Result: ociMismatch}
	}}
	config := ownerConfiguration()
	request := ownerManifestRequest()
	project := request.Address.project()
	config.Projects = map[OwnerProject]OwnerScope{project: config.Environments[testAddress]}
	delete(config.Environments, testAddress)
	handler, err := newManifestOwner(config, backend)
	if err != nil {
		t.Fatal(err)
	}
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		name   string
		change func(*manifestRequest)
		peer   *tls.ConnectionState
		want   int
	}{
		{"new application and environment", func(r *manifestRequest) {
			r.Address.ApplicationID, r.Address.EnvironmentID = "new-app", "new-env"
		}, verified, http.StatusOK},
		{"new environment", func(r *manifestRequest) { r.Address.EnvironmentID = "other-env" }, verified, http.StatusOK},
		{"another account", func(r *manifestRequest) { r.Address.AccountID = "other-account" }, verified, http.StatusForbidden},
		{"another project", func(r *manifestRequest) { r.Address.ProjectID = "other-project" }, verified, http.StatusForbidden},
		{"another profile", func(r *manifestRequest) { r.PlatformProfileID = "other-profile" }, verified, http.StatusForbidden},
		{"another repository", func(r *manifestRequest) {
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: "team/other", Digest: requestedDigest})
		}, verified, http.StatusForbidden},
		{"invalid application", func(r *manifestRequest) { r.Address.ApplicationID = "*" }, verified, http.StatusBadRequest},
		{"missing environment", func(r *manifestRequest) { r.Address.EnvironmentID = "" }, verified, http.StatusBadRequest},
		{"another mTLS peer", func(*manifestRequest) {}, ownerVerifiedTLS(t, "spiffe://iam.test/installation/other"), http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := ownerManifestRequest()
			test.change(&request)
			before := reads
			w := serveManifestOwner(t, handler, ownerRequestJSON(t, request), test.peer)
			if w.Code != test.want || (reads > before) != (test.want == http.StatusOK) {
				t.Fatalf("manifest owner returned %d, want %d, made %d OCI reads", w.Code, test.want, reads-before)
			}
			if test.want == http.StatusOK {
				response, err := decodeReply(w.Body.Bytes())
				if err != nil || response.Address != request.Address {
					t.Fatalf("project response lost exact environment correlation: %v, %v", response.Address, err)
				}
			}
		})
	}
}

func TestManifestOwnerApplicationRepositories(t *testing.T) {
	address := store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	const repo = "iori/apps/acc0123456789abcdefg--iap-0123456789abcdefg"
	const otherAccount = "acc1123456789abcdefg"
	const otherAccountRepo = "iori/apps/acc1123456789abcdefg--iap-0123456789abcdefg"
	const legacyRepo = "iori/apps-fixture/image"
	legacyAddress := address
	legacyAddress.EnvironmentID = "ien-1123456789abcdefg"
	differentProfileAddress := address
	differentProfileAddress.EnvironmentID = "ien-3123456789abcdefg"
	config := ownerConfiguration()
	config.ApplicationProfileID = "initial"
	config.Profiles["other"] = PlatformProfile{Platforms: []string{"linux/amd64"}}
	config.Environments = map[store.Address]OwnerScope{
		legacyAddress:           {PlatformProfileID: "initial", Repositories: []string{legacyRepo}},
		differentProfileAddress: {PlatformProfileID: "other", Repositories: []string{legacyRepo}},
	}
	var reads int
	backend := ownerBackendFixture{check: func(_ context.Context, item manifestItem, profile PlatformProfile) manifestResult {
		reads++
		if !slices.Equal(profile.Platforms, []string{"linux/amd64"}) {
			t.Fatal("OCI read used the wrong platform profile")
		}
		return manifestResult{ItemID: item.ItemID, Result: ociMismatch}
	}}
	handler, err := newManifestOwner(config, backend)
	if err != nil {
		t.Fatal(err)
	}
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		name   string
		change func(*manifestRequest)
		want   int
	}{
		{name: "new environment", want: http.StatusOK},
		{name: "other new environment of same application", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address.EnvironmentID = "ien-2123456789abcdefg"
		}},
		{name: "same address with existing legacy scope", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address = addressFromStore(legacyAddress)
		}},
		{name: "separate legacy repository", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address = addressFromStore(legacyAddress)
			r.Items[0].Repository = legacyRepo
		}},
		{name: "same application ID and own repository in another account", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address.AccountID = otherAccount
			r.Address.ProjectID = "prj1123456789abcdefg"
			r.Items[0].Repository = otherAccountRepo
		}},
		{name: "same application ID cannot use the first account repository", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address.AccountID = otherAccount
			r.Address.ProjectID = "prj1123456789abcdefg"
		}},
		{name: "same application ID cannot use the second account repository", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Items[0].Repository = otherAccountRepo
		}},
		{name: "non-native project ID", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address.ProjectID = "legacy-project"
		}},
		{name: "another application", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address.ApplicationID = "iap-1123456789abcdefg"
		}},
		{name: "non-native environment ID", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address.EnvironmentID = "legacy-env"
		}},
		{name: "wrong platform profile", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.PlatformProfileID = "other"
		}},
		{name: "noncanonical repository suffix", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Items[0].Repository += "/child"
		}},
		{name: "former project-bearing repository path", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Items[0].Repository = "iori/apps/" + address.AccountID + "/" + address.ProjectID + "/" + address.ApplicationID
		}},
		{name: "authorized static item after native item", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address = addressFromStore(legacyAddress)
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: legacyRepo, Digest: requestedDigest})
		}},
		{name: "native item after authorized static item", want: http.StatusOK, change: func(r *manifestRequest) {
			r.Address = addressFromStore(legacyAddress)
			r.Items[0].Repository = legacyRepo
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: repo, Digest: requestedDigest})
		}},
		{name: "static item outside scope", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: legacyRepo, Digest: requestedDigest})
		}},
		{name: "static item belongs to a different project", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address = addressFromStore(legacyAddress)
			r.Address.ProjectID = "prj1123456789abcdefg"
			r.Items[0].Repository = legacyRepo
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: repo, Digest: requestedDigest})
		}},
		{name: "separately authorized static item on a different profile", want: http.StatusForbidden, change: func(r *manifestRequest) {
			r.Address = addressFromStore(differentProfileAddress)
			r.Items = append(r.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: legacyRepo, Digest: requestedDigest})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := ownerManifestRequest()
			request.Address = addressFromStore(address)
			request.Items[0].Repository = repo
			if test.change != nil {
				test.change(&request)
			}
			reads = 0
			w := serveManifestOwner(t, handler, ownerRequestJSON(t, request), verified)
			if w.Code != test.want {
				t.Fatalf("manifest owner returned %d, want %d", w.Code, test.want)
			}
			if test.want != http.StatusOK {
				if reads != 0 {
					t.Fatalf("denied batch read %d OCI manifests", reads)
				}
				return
			}
			response, err := decodeReply(w.Body.Bytes())
			if reads != len(request.Items) || err != nil || response.Address != request.Address {
				t.Fatalf("application response lost exact OCI reads or address: %d reads, %v, %v", reads, response.Address, err)
			}
		})
	}
}

func TestManifestOwnerExplicitEmptyScopes(t *testing.T) {
	backend := ownerBackendFixture{check: func(context.Context, manifestItem, PlatformProfile) manifestResult {
		t.Fatal("empty manifest scope reached the OCI reader")
		return manifestResult{}
	}}
	config := ownerConfiguration()
	config.Environments = nil
	config.EmptyScopes = true
	handler, err := newManifestOwner(config, backend)
	if err != nil {
		t.Fatal(err)
	}
	w := serveManifestOwner(t, handler, ownerRequestJSON(t, ownerManifestRequest()), ownerVerifiedTLS(t, ownerCaller))
	if w.Code != http.StatusForbidden {
		t.Fatalf("empty manifest scope returned %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestManifestOwnerRejectsInvalidScopes(t *testing.T) {
	project := addressFromStore(testAddress).project()
	scope := OwnerScope{PlatformProfileID: "initial", Repositories: []string{"team/image"}}
	for _, test := range []struct {
		name   string
		change func(*OwnerConfig)
	}{
		{"implicit empty scopes", func(c *OwnerConfig) { c.Environments = nil }},
		{"empty mode with environment scope", func(c *OwnerConfig) { c.EmptyScopes = true }},
		{"empty mode with project scope", func(c *OwnerConfig) {
			c.Environments = nil
			c.Projects = map[OwnerProject]OwnerScope{project: scope}
			c.EmptyScopes = true
		}},
		{"empty mode with application profile", func(c *OwnerConfig) {
			c.Environments = nil
			c.ApplicationProfileID, c.EmptyScopes = "initial", true
		}},
		{"unknown application profile", func(c *OwnerConfig) {
			c.ApplicationProfileID = "other"
		}},
		{"malformed application profile", func(c *OwnerConfig) {
			c.ApplicationProfileID = "initial/other"
		}},
		{"reserved repository in environment scope", func(c *OwnerConfig) {
			c.Environments[testAddress] = OwnerScope{PlatformProfileID: "initial", Repositories: []string{"iori/apps/example"}}
		}},
		{"reserved repository in project scope", func(c *OwnerConfig) {
			c.Environments = nil
			c.Projects = map[OwnerProject]OwnerScope{project: {PlatformProfileID: "initial", Repositories: []string{"iori/apps/example"}}}
		}},
		{"overlapping environment and project", func(c *OwnerConfig) {
			c.Projects = map[OwnerProject]OwnerScope{project: scope}
		}},
		{"project wildcard", func(c *OwnerConfig) {
			c.Projects = map[OwnerProject]OwnerScope{{AccountID: project.AccountID, ProjectID: "*"}: scope}
		}},
		{"missing project account", func(c *OwnerConfig) {
			c.Projects = map[OwnerProject]OwnerScope{{ProjectID: project.ProjectID}: scope}
		}},
		{"unknown project profile", func(c *OwnerConfig) {
			c.Environments = nil
			c.Projects = map[OwnerProject]OwnerScope{project: {PlatformProfileID: "other", Repositories: scope.Repositories}}
		}},
		{"project repository wildcard", func(c *OwnerConfig) {
			c.Environments = nil
			c.Projects = map[OwnerProject]OwnerScope{project: {PlatformProfileID: "initial", Repositories: []string{"team/*"}}}
		}},
		{"repeated project repository", func(c *OwnerConfig) {
			c.Environments = nil
			c.Projects = map[OwnerProject]OwnerScope{project: {PlatformProfileID: "initial", Repositories: []string{"team/image", "team/image"}}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := ownerConfiguration()
			test.change(&config)
			if _, err := newManifestOwner(config, ownerBackendFixture{}); err == nil {
				t.Fatal("manifest owner accepted invalid scopes")
			}
		})
	}
}

func TestManifestOwnerRejectsPolicyDriftBeforeCheckingImages(t *testing.T) {
	policy, _ := testAttestationPolicy()
	policy.UsableFor = time.Second
	p1 := &TrustedBuildPolicy{ID: "builder", Revision: "p1"}
	p2 := &TrustedBuildPolicy{ID: "builder", Revision: "p2"}
	for _, tc := range []struct {
		name        string
		caller      *TrustedBuildPolicy
		installed   *TrustedBuildPolicy
		wantStatus  int
		wantBackend int
	}{
		{"old caller against new owner", p1, p2, http.StatusServiceUnavailable, 0},
		{"base caller against trusted owner", nil, p2, http.StatusServiceUnavailable, 0},
		{"trusted caller against base owner", p1, nil, http.StatusServiceUnavailable, 0},
		{"same revision with different policy ID", p1, &TrustedBuildPolicy{ID: "other", Revision: "p1"}, http.StatusServiceUnavailable, 0},
		{"same trusted epoch", p2, p2, http.StatusOK, 1},
		{"both base", nil, nil, http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := ownerConfiguration()
			config.Profiles["initial"] = PlatformProfile{Platforms: []string{"linux/amd64"}, TrustedBuild: tc.installed}
			if tc.installed != nil {
				config.Attestations = map[TrustedBuildPolicy]OwnerAttestationPolicy{
					*tc.installed: {AttestationPolicy: policy, ReadEnvelope: func(_ context.Context, _, _ string) ([]byte, error) {
						t.Fatal("negative OCI result reached the attestation source")
						return nil, nil
					}},
				}
			}
			calls := 0
			backend := ownerBackendFixture{check: func(_ context.Context, item manifestItem, _ PlatformProfile) manifestResult {
				calls++
				return manifestResult{ItemID: item.ItemID, Result: ociMismatch}
			}}
			handler, err := newManifestOwner(config, backend)
			if err != nil {
				t.Fatal(err)
			}
			request := ownerManifestRequest()
			request.TrustedBuild = tc.caller
			response := serveManifestOwner(t, handler, ownerRequestJSON(t, request), ownerVerifiedTLS(t, ownerCaller))
			if response.Code != tc.wantStatus || calls != tc.wantBackend {
				t.Fatalf("status %d and %d OCI calls, want %d and %d", response.Code, calls, tc.wantStatus, tc.wantBackend)
			}
			if tc.wantStatus == http.StatusOK {
				reply, err := decodeReply(response.Body.Bytes())
				if err != nil || len(reply.Results) != 1 || reply.Results[0].Result != ociMismatch || !sameTrustedBuild(reply.TrustedBuild, tc.installed) {
					t.Fatalf("negative result lost the installed policy: %v", err)
				}
			}
		})
	}
}

func TestManifestOwnerChecksWholeBatchBeforeOCI(t *testing.T) {
	backend := ownerBackendFixture{check: func(context.Context, manifestItem, PlatformProfile) manifestResult {
		t.Fatal("part of a forbidden batch reached the OCI reader")
		return manifestResult{}
	}}
	handler, err := newManifestOwner(ownerConfiguration(), backend)
	if err != nil {
		t.Fatal(err)
	}
	request := ownerManifestRequest()
	request.Items = append(request.Items, manifestItem{ItemID: "two", ComponentID: "beta", Repository: "other/image", Digest: requestedDigest})
	body := ownerRequestJSON(t, request)
	verified := ownerVerifiedTLS(t, ownerCaller)
	for _, test := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, checkManifestPath, http.StatusMethodNotAllowed},
		{http.MethodPost, checkManifestPath + "/", http.StatusNotFound},
		{http.MethodPost, checkManifestPath + "?scope=other", http.StatusNotFound},
		{http.MethodPost, checkManifestPath, http.StatusForbidden},
	} {
		req := httptest.NewRequest(test.method, test.path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = verified
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != test.want {
			t.Fatalf("%s %s = %d, want %d", test.method, test.path, w.Code, test.want)
		}
	}
}

func TestManifestOwnerUsesRealVerifiedClientCertificate(t *testing.T) {
	var calls atomic.Int32
	backend := ownerBackendFixture{check: func(_ context.Context, item manifestItem, _ PlatformProfile) manifestResult {
		calls.Add(1)
		return manifestResult{ItemID: item.ItemID, Result: "unavailable"}
	}}
	handler, err := newManifestOwner(ownerConfiguration(), backend)
	if err != nil {
		t.Fatal(err)
	}
	caPair, ca := clientCA(t)
	certificate, _ := ownerClientCertificate(t, caPair, ca, ownerCaller)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientRoots}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.Certificates = []tls.Certificate{certificate}
	response, err := client.Post(server.URL+checkManifestPath, "application/json", strings.NewReader(ownerRequestJSON(t, ownerManifestRequest())))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatalf("verified request and OCI uncertainty returned %d with %d OCI calls", response.StatusCode, calls.Load())
	}
}

func ownerConfiguration() OwnerConfig {
	return OwnerConfig{
		InstallationID: "install-1", CallerURI: ownerCaller, RegistryID: "registry-one", Timeout: 2 * time.Second,
		Profiles:     map[string]PlatformProfile{"initial": {Platforms: []string{"linux/amd64"}}},
		Environments: map[store.Address]OwnerScope{testAddress: {PlatformProfileID: "initial", Repositories: []string{"team/image"}}},
	}
}

func ownerManifestRequest() manifestRequest {
	return manifestRequest{
		Version: 1, RequestID: "DEADBEEF", InstallationID: "install-1", Address: addressFromStore(testAddress),
		RegistryID: "registry-one", PlatformProfileID: "initial",
		Items: []manifestItem{{ItemID: "one", ComponentID: "alpha", Repository: "team/image", Digest: requestedDigest}},
	}
}

func ownerRequestJSON(t *testing.T, request manifestRequest) string {
	t.Helper()
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func serveManifestOwner(t *testing.T, handler http.Handler, payload string, state *tls.ConnectionState) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, checkManifestPath, strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = state
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func ownerVerifiedTLS(t *testing.T, names ...string) *tls.ConnectionState {
	t.Helper()
	caPair, ca := clientCA(t)
	_, leaf := ownerClientCertificate(t, caPair, ca, names...)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{VerifiedChains: chains, PeerCertificates: []*x509.Certificate{leaf}}
}

func ownerClientCertificate(t *testing.T, caPair tls.Certificate, ca *x509.Certificate, names ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for _, name := range names {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		certificate.URIs = append(certificate.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, ca, public, caPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, leaf
}
