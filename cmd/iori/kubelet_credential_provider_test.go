// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	providerRegistry = "zot.example.test:5000"
	providerAccount  = "acc0123456789abcdefg"
	providerApp      = "iap-0123456789abcdefg"
	providerRepo     = providerRegistry + "/iori/apps/" + providerAccount + "--" + providerApp
	providerCarrier  = providerRegistry + "/iori/platform/launch-init"
	providerVersion  = "credentialprovider.kubelet.k8s.io/v1"
)

func projectedTestJWT(account, app, subject, podUID string) string {
	payload := fmt.Sprintf(`{"iss":"https://issuer.example.test","sub":%q,"aud":["zot-pull"],"kubernetes.io":{`+
		`"namespace":%q,"serviceaccount":{"name":%q,"uid":"fixture-sa-uid"},"pod":{"name":"fixture-pod","uid":%q}}}`,
		subject, account, app, podUID)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"fixture"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".Zml4dHVyZQ"
}

func TestKubeletCredentialProviderV1(t *testing.T) {
	appSubject := "system:serviceaccount:" + providerAccount + ":" + providerApp
	token := projectedTestJWT(providerAccount, providerApp, appSubject, "fixture-pod-uid")
	otherAccount := "acc1123456789abcdefg"
	otherToken := projectedTestJWT(otherAccount, providerApp, "system:serviceaccount:"+otherAccount+":"+providerApp, "fixture-pod-uid")
	carrierDigest := "@sha256:" + strings.Repeat("a", 64)

	for _, tc := range []struct {
		name, image, token, allowed string
		configureCarrier            bool
	}{
		{name: "normalized kubelet repository", image: providerRepo, token: token, allowed: providerRepo},
		{name: "digest-qualified repository", image: providerRepo + carrierDigest, token: token, allowed: providerRepo},
		{name: "foreign registry", image: "other.example.test/iori/apps/" + providerAccount + "--" + providerApp, token: token},
		{name: "registry suffix", image: strings.Replace(providerRepo, "zot.example.test", "zot.example.test.attacker.test", 1), token: token},
		{name: "foreign registry port", image: strings.Replace(providerRepo, ":5000", ":443", 1), token: token},
		{name: "wrong account same application", image: providerRepo, token: otherToken},
		{name: "foreign application", image: strings.Replace(providerRepo, providerApp, "iap-1123456789abcdefg", 1), token: token},
		{name: "nested path", image: providerRepo + "/other", token: token},
		{name: "repository name extension", image: providerRepo + "-other", token: token},
		{name: "old project-bearing path", image: providerRegistry + "/iori/apps/" + providerAccount + "/prj0123456789abcdefg/" + providerApp, token: token},
		{name: "arbitrary repository at same registry", image: providerRegistry + "/elsewhere/image", token: token},
		{name: "tagged input", image: providerRepo + ":latest", token: token},
		{name: "missing token", image: providerRepo},
		{name: "malformed token", image: providerRepo, token: "WONT-LOG-THIS"},
		{name: "unbound service account token", image: providerRepo, token: projectedTestJWT(providerAccount, providerApp, appSubject, "")},
		{name: "mismatched JWT subject", image: providerRepo, token: projectedTestJWT(providerAccount, providerApp, "system:serviceaccount:foreign:"+providerApp, "fixture-pod-uid")},
		{name: "carrier absent from config", image: providerCarrier, token: token},
		{name: "configured carrier repository", image: providerCarrier, token: token, allowed: providerCarrier, configureCarrier: true},
		{name: "configured carrier digest", image: providerCarrier + carrierDigest, token: token, allowed: providerCarrier, configureCarrier: true},
		{name: "foreign carrier digest", image: providerCarrier + "@sha256:" + strings.Repeat("b", 64), token: token, configureCarrier: true},
		{name: "carrier with no app token", image: providerCarrier, configureCarrier: true},
		{name: "configured carrier still returns only application entry", image: providerRepo, token: token, allowed: providerRepo, configureCarrier: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--registry", providerRegistry}
			if tc.configureCarrier {
				args = append(args, "--carrier-image", providerCarrier+carrierDigest)
			}
			wire := fmt.Sprintf(`{"apiVersion":%q,"kind":"CredentialProviderRequest","image":%q,"serviceAccountToken":%q,`+
				`"serviceAccountAnnotations":{"ignored":"value"}}`, providerVersion, tc.image, tc.token)
			var stdout, stderr bytes.Buffer
			if code := runKubeletCredentialProvider(args, strings.NewReader(wire), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatal("credential provider must exit successfully with no diagnostics")
			}
			var result struct {
				APIVersion    string `json:"apiVersion"`
				Kind          string `json:"kind"`
				CacheKeyType  string `json:"cacheKeyType"`
				CacheDuration string `json:"cacheDuration"`
				Auth          map[string]struct {
					Username string `json:"username"`
					Password string `json:"password"`
				} `json:"auth"`
			}
			if json.Unmarshal(stdout.Bytes(), &result) != nil || result.APIVersion != providerVersion ||
				result.Kind != "CredentialProviderResponse" || result.CacheKeyType != "Image" || result.CacheDuration != "0s" {
				t.Fatal("invalid response envelope or cache policy")
			}
			if tc.allowed == "" {
				if result.Auth != nil || strings.Contains(stdout.String(), "WONT-LOG-THIS") {
					t.Fatal("unmatched request had credential material in stdout")
				}
				return
			}
			auth := result.Auth[tc.allowed]
			if len(result.Auth) != 1 || auth.Username != "zot" || auth.Password != tc.token {
				t.Fatal("response must carry only the original token for the selected repository")
			}
		})
	}
}

func TestKubeletCredentialProviderRejectsInvalidProtocolAndConfig(t *testing.T) {
	args := []string{"--registry", providerRegistry}
	request := `{"apiVersion":"credentialprovider.kubelet.k8s.io/v1","kind":"CredentialProviderRequest","image":"` + providerRepo + `","serviceAccountToken":"WONT-LOG-THIS"}`
	for _, tc := range []struct {
		name, stdin string
		args        []string
		want        int
	}{
		{name: "wrong version", stdin: strings.Replace(request, "/v1", "/v1beta1", 1), args: args, want: 1},
		{name: "wrong kind", stdin: strings.Replace(request, "CredentialProviderRequest", "CredentialProviderResponse", 1), args: args, want: 1},
		{name: "trailing object", stdin: request + `{}`, args: args, want: 1},
		{name: "overlong request", stdin: request + strings.Repeat(" ", 32<<10), args: args, want: 1},
		{name: "unknown argument", args: []string{"--WONT-LOG-THIS"}, want: 2},
		{name: "missing registry", want: 2},
		{name: "registry URL", args: []string{"--registry", "https://" + providerRegistry}, want: 2},
		{name: "registry path", args: []string{"--registry", providerRegistry + "/prefix"}, want: 2},
		{name: "wildcard registry", args: []string{"--registry", "*.example.test"}, want: 2},
		{name: "unqualified registry", args: []string{"--registry", "registry"}, want: 2},
		{name: "carrier without digest", args: append(args, "--carrier-image", providerCarrier), want: 2},
		{name: "carrier on foreign registry", args: append(args, "--carrier-image", "other.example.test/launcher@sha256:"+strings.Repeat("a", 64)), want: 2},
		{name: "carrier in application repository", args: append(args, "--carrier-image", providerRepo+"@sha256:"+strings.Repeat("a", 64)), want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if exitCode := runKubeletCredentialProvider(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr); exitCode != tc.want {
				t.Fatalf("exit code = %d, want %d", exitCode, tc.want)
			}
			if stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), "WONT-LOG-THIS") {
				t.Fatal("invalid invocation must only emit a generic diagnostic")
			}
		})
	}
}
