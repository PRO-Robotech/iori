// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const (
	fixtureAccount     = "acc00000000000000001"
	fixtureApplication = "iap-00000000000000002"
	fixtureImporter    = "bootstrap.fixture.test:5055"
	fixtureRepository  = "iori/imports/example-app"
)

func TestApplicationImageRequiresCanonicalScopeAndPinnedImport(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	valid := ApplicationConfig{AccountID: fixtureAccount, ApplicationID: fixtureApplication,
		Registry: fixtureImporter, Source: fixtureImporter + "/" + fixtureRepository + "@" + digest}
	want := destinationHost + "/iori/apps/" + fixtureAccount + "--" + fixtureApplication + "@" + digest
	if image, err := ApplicationImage(valid); err != nil || image != want {
		t.Fatalf("want exact destination %q, got %q (%v)", want, image, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*ApplicationConfig)
	}{
		{"invalid account", func(c *ApplicationConfig) { c.AccountID = strings.ToUpper(c.AccountID) }},
		{"invalid application", func(c *ApplicationConfig) { c.ApplicationID = "iap-a" }},
		{"foreign registry", func(c *ApplicationConfig) {
			c.Source = strings.Replace(c.Source, fixtureImporter, "other.test:5055", 1)
		}},
		{"registry without explicit port", func(c *ApplicationConfig) {
			c.Registry = "bootstrap.fixture.test"
			c.Source = strings.Replace(c.Source, fixtureImporter, c.Registry, 1)
		}},
		{"unsupported port", func(c *ApplicationConfig) {
			c.Registry = "bootstrap.fixture.test:65536"
			c.Source = strings.Replace(c.Source, fixtureImporter, c.Registry, 1)
		}},
		{"Zot as bootstrap registry", func(c *ApplicationConfig) {
			c.Registry = destinationHost
			c.Source = strings.Replace(c.Source, fixtureImporter, c.Registry, 1)
		}},
		{"source includes scheme", func(c *ApplicationConfig) { c.Source = "https://" + c.Source }},
		{"carrier source", func(c *ApplicationConfig) {
			c.Source = strings.Replace(c.Source, fixtureRepository, "iori/iori-launch-init", 1)
		}},
		{"local carrier reference", func(c *ApplicationConfig) { c.Source = carrierReference }},
		{"nested import", func(c *ApplicationConfig) {
			c.Source = strings.Replace(c.Source, fixtureRepository, fixtureRepository+"/sub", 1)
		}},
		{"uppercase import", func(c *ApplicationConfig) { c.Source = strings.Replace(c.Source, "example-app", "Example-App", 1) }},
		{"mutable source", func(c *ApplicationConfig) { c.Source = fixtureImporter + "/" + fixtureRepository + ":latest" }},
		{"tag plus digest", func(c *ApplicationConfig) { c.Source = strings.Replace(c.Source, "@", ":latest@", 1) }},
		{"non-SHA-256 digest", func(c *ApplicationConfig) { c.Source = strings.Replace(c.Source, "sha256", "sha512", 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.change(&cfg)
			if image, err := ApplicationImage(cfg); err == nil || image != "" {
				t.Fatal("the invalid import resolved to a Zot reference")
			}
		})
	}
}

func TestApplicationSourceRequiresSinglePinnedLinuxAMD64Manifest(t *testing.T) {
	const (
		manifestMedia = "application/vnd.oci.image.manifest.v1+json"
		indexMedia    = "application/vnd.oci.image.index.v1+json"
		configMedia   = "application/vnd.oci.image.config.v1+json"
		linuxAMD64    = `{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`
	)
	for _, tc := range []struct {
		name, config        string
		index, tamperConfig bool
		tamperManifest      bool
		want                bool
	}{
		{name: "single linux amd64", config: linuxAMD64, want: true},
		{name: "arm64", config: strings.Replace(linuxAMD64, "amd64", "arm64", 1)},
		{name: "windows", config: strings.Replace(linuxAMD64, "linux", "windows", 1)},
		{name: "unverified config", config: linuxAMD64, tamperConfig: true},
		{name: "unverified manifest", config: linuxAMD64, tamperManifest: true},
		{name: "index with a single otherwise valid platform", config: linuxAMD64, index: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configDigest := "sha256:" + hashBytes([]byte(tc.config))
			manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[]}`,
				manifestMedia, configMedia, configDigest, len(tc.config))
			manifestDigest := "sha256:" + hashBytes([]byte(manifest))
			index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`,
				indexMedia, manifestMedia, manifestDigest, len(manifest))
			indexDigest := "sha256:" + hashBytes([]byte(index))
			configResponse, manifestResponse := tc.config, manifest
			if tc.tamperConfig {
				configResponse = strings.Replace(configResponse, "amd64", "arm64", 1)
			}
			if tc.tamperManifest {
				manifestResponse += "\n"
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
					t.Error("bootstrap reads must use unauthenticated GET")
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				switch r.URL.Path {
				case "/v2/" + fixtureRepository + "/manifests/" + manifestDigest:
					w.Header().Set("Content-Type", manifestMedia)
					_, _ = io.WriteString(w, manifestResponse)
				case "/v2/" + fixtureRepository + "/manifests/" + indexDigest:
					w.Header().Set("Content-Type", indexMedia)
					_, _ = io.WriteString(w, index)
				case "/v2/" + fixtureRepository + "/blobs/" + configDigest:
					w.Header().Set("Content-Type", configMedia)
					_, _ = io.WriteString(w, configResponse)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			authority := strings.TrimPrefix(server.URL, "https://")
			digest := manifestDigest
			if tc.index {
				digest = indexDigest
			}
			cfg := ApplicationConfig{AccountID: fixtureAccount, ApplicationID: fixtureApplication,
				Registry: authority, Source: authority + "/" + fixtureRepository + "@" + digest}
			expected, err := cfg.subject()
			if err != nil {
				t.Fatal(err)
			}
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			if err := verifyApplicationSource(t.Context(), authority, expected, ca); (err == nil) != tc.want {
				t.Fatalf("want accepted=%t, got %v", tc.want, err)
			}
		})
	}
}

func TestApplicationTokenRequiresExactPodBoundPublisherScope(t *testing.T) {
	const uid = "9f8d3500-c53d-41a1-ac83-8107c4dc6954"
	sa := fixtureAccount + "--" + fixtureApplication
	for _, tc := range []struct {
		name, namespace, serviceAccount, subjectAccount, podUID string
		audience                                                []string
		want                                                    bool
		wantCarrier                                             bool
	}{
		{"application projection", applicationNamespace, sa, sa, uid, []string{applicationAudience}, true, false},
		{"runtime audience", applicationNamespace, sa, sa, uid, []string{"https://" + destinationHost + "/runtime"}, false, false},
		{"dual audience", applicationNamespace, sa, sa, uid, []string{applicationAudience, "other"}, false, false},
		{"retired publisher", namespace, publicationName, publicationName, uid, []string{carrierAudience}, false, false},
		{"carrier controller", applicationNamespace, "application-publisher", "application-publisher", uid, []string{carrierAudience}, false, true},
		{"app worker with carrier audience", applicationNamespace, sa, sa, uid, []string{carrierAudience}, false, false},
		{"other application service account", applicationNamespace, sa + "9", sa, uid, []string{applicationAudience}, false, false},
		{"other subject", applicationNamespace, sa, sa + "9", uid, []string{applicationAudience}, false, false},
		{"unbound token", applicationNamespace, sa, sa, "", []string{applicationAudience}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := json.Marshal(map[string]any{
				"iss": applicationIssuer, "aud": tc.audience,
				"sub": "system:serviceaccount:" + tc.namespace + ":" + tc.subjectAccount,
				"kubernetes.io": map[string]any{
					"namespace": tc.namespace, "serviceaccount": map[string]string{"name": tc.serviceAccount, "uid": uid},
					"pod": map[string]string{"uid": tc.podUID},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
			if err := validateApplicationToken([]byte(token), sa, uid); (err == nil) != tc.want {
				t.Fatalf("want accepted=%t, got %v", tc.want, err)
			} else if err != nil && strings.Contains(err.Error(), token) {
				t.Fatal("validation error exposed the publisher token")
			}
			const replacementUID = "e08d3500-c53d-41a1-ac83-8107c4dc6954"
			if validateApplicationToken([]byte(token), sa, replacementUID) == nil {
				t.Fatal("accepted a token belonging to another incarnation of the ServiceAccount")
			}
			if err := validatePublisherToken([]byte(token), applicationNamespace, "application-publisher", carrierAudience, ""); (err == nil) != tc.wantCarrier {
				t.Fatalf("want accepted for launcher=%t, got %v", tc.wantCarrier, err)
			}
		})
	}
}

func TestApplicationPublishRequiresSignatureAndFinalManifestReadback(t *testing.T) {
	const manifest = `{"schemaVersion":2}`
	digest := "sha256:" + hashBytes([]byte(manifest))
	cfg := ApplicationConfig{AccountID: fixtureAccount, ApplicationID: fixtureApplication,
		Registry: fixtureImporter, Source: fixtureImporter + "/" + fixtureRepository + "@" + digest}
	expected, err := cfg.subject()
	if err != nil {
		t.Fatal(err)
	}
	otherImage := strings.Replace(expected.image, cfg.ApplicationID, "iap-00000000000000003", 1)
	for _, tc := range []struct {
		name, bundleReference, registryReference string
		finalManifest                            string
		want                                     bool
	}{
		{"exact readback", expected.image, expected.image, manifest, true},
		{"bundle from another application at the same digest", otherImage, expected.image, manifest, false},
		{"registry signature from another application at the same digest", expected.image, otherImage, manifest, false},
		{"registry signature lacks a signed reference", expected.image, "", manifest, false},
		{"manifest unavailable after signature readback", expected.image, expected.image, "", false},
		{"manifest changed after signature readback", expected.image, expected.image, `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			tools := tooling{dir: work, cosign: work + "/cosign", skopeo: work + "/skopeo", publicKey: []byte("fixture"), env: []string{"PATH=/usr/bin:/bin"}}
			statement := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":%q,"subject":[{"digest":{"sha256":%q},"annotations":{%q:%q}}]}`,
				signatureType, strings.TrimPrefix(digest, "sha256:"), applicationAnnotation, tc.bundleReference)
			bundle := fmt.Sprintf(`{"mediaType":%q,"verificationMaterial":{"publicKey":{"hint":"kid"}},"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":%q,"signatures":[{"sig":"U0lH"}]}}`,
				bundleMedia, base64.StdEncoding.EncodeToString([]byte(statement)))
			annotation := "{}"
			if tc.registryReference != "" {
				annotation = fmt.Sprintf(`{%q:%q}`, applicationAnnotation, tc.registryReference)
			}
			reply := fmt.Sprintf(`[{"critical":{"type":%q,"identity":{"docker-reference":%q},"image":{"docker-manifest-digest":%q}},"optional":%s}]`,
				signatureType, expected.image, digest, annotation)
			for name, content := range map[string]string{"bundle": bundle, "reply": reply, "manifest": manifest, "final": tc.finalManifest} {
				if err := os.WriteFile(tools.path(name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cosign := `#!/bin/sh
printf '%s\n' "$*" >> trace
case "$1" in
  version) printf '%s\n' 'GitVersion: v3.1.6';;
  import-key-pair) test -n "$COSIGN_PASSWORD" && printf fixture > cosign.pub;;
  sign) test -n "$COSIGN_PASSWORD" && cp bundle signature.json;;
  verify) cat reply;;
  verify-blob-attestation) touch verified;;
  *) exit 1;;
esac
`
			skopeo := `#!/bin/sh
printf '%s\n' "$*" >> trace
case "$1" in
  --tmpdir) exit 0;;
  inspect) if [ -f verified ]; then test -s final && cat final; else cat manifest; fi;;
  *) exit 1;;
esac
`
			for path, script := range map[string]string{tools.cosign: cosign, tools.skopeo: skopeo} {
				if err := os.WriteFile(path, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := tools.publishApplication(t.Context(), expected); (err == nil) != tc.want {
				t.Fatalf("want published=%t, got %v", tc.want, err)
			}
			if !tc.want {
				return
			}
			trace, err := os.ReadFile(tools.path("trace"))
			if err != nil {
				t.Fatal(err)
			}
			steps := strings.Split(strings.TrimSpace(string(trace)), "\n")
			if len(steps) != 8 || !strings.Contains(steps[1], "--src-no-creds --remove-signatures --preserve-digests") ||
				!strings.Contains(steps[1], "--src-tls-verify=true --src-cert-dir /inputs/source") ||
				!strings.HasSuffix(steps[1], "docker://"+expected.source+" docker://"+expected.image) ||
				!strings.HasPrefix(steps[3], "import-key-pair ") || !strings.Contains(steps[4], applicationAnnotation+"="+expected.image) ||
				!strings.HasPrefix(steps[5], "verify ") || !strings.HasPrefix(steps[6], "verify-blob-attestation ") ||
				!strings.HasPrefix(steps[7], "inspect --raw ") || !strings.HasSuffix(steps[7], "docker://"+expected.image) {
				t.Fatal("publication did not copy, sign and read back the exact expected reference")
			}
			policy, err := os.ReadFile(tools.path("copy-policy.json"))
			if err != nil {
				t.Fatal(err)
			}
			wantPolicy := fmt.Sprintf(`{"default":[{"type":"reject"}],"transports":{"docker":{%q:[{"type":"insecureAcceptAnything"}]}}}`, expected.source)
			if string(policy) != wantPolicy {
				t.Fatalf("unexpected application copy policy: %s", policy)
			}
		})
	}
}
