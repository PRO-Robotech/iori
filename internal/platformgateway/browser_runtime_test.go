//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
)

func browserMaterialFixture(t *testing.T) (*runtimeFixture, gatewayMaterial, *Gateway, string) {
	t.Helper()
	t.Setenv(metricsInstallationEnv, "install")
	t.Setenv(metricsClusterEnv, "iori-kind")
	t.Setenv(metricsRegistryEnv, "ed7daf76-3f52-48bf-ac9f-25f17d072f53")
	t.Setenv(cliportal.BrowserOriginEnv, cliportal.KindBrowserOrigin)
	fixture := systemKanameFixture(t)
	raw := fixture.metricsGeneration(42)
	raw["browser.id"] = []byte(consoleTestClient)
	fixture.publish(raw)
	material := fixture.loadedMaterial()
	hosts := routeTestHosts
	hosts.Primary = ioriKindHost
	hosts.Kaname = kanameKindHost + ":9096"
	g, err := material.newRuntimeGateway(hosts, material.upstreams(), NewPolicy(policyUser(), nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.CloseIdleConnections)
	value := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	rendered := fmt.Sprintf(`{"clientId":%q,"clientSecret":%q,"activeKey":"v2","sessionKeys":{"v1":%q,"v2":%q}}`,
		consoleTestClient, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), value(2), value(3))
	return fixture, material, g, rendered
}

func TestBrowserRuntimeActivation(t *testing.T) {
	_, material, g, rendered := browserMaterialFixture(t)
	snapshot := []byte(rendered)
	handler, closeBrowser, err := material.publicHandler(g, func() ([]byte, error) { return snapshot, nil })
	if !bytes.Equal(snapshot, make([]byte, len(snapshot))) {
		t.Fatal("secret snapshot not cleared")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer closeBrowser()
	if _, ok := handler.(*browserGateway); !ok {
		t.Fatal("missing protected browser")
	}
	b := consolePeer{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = strings.TrimPrefix(cliportal.KindBrowserOrigin, "https://")
		handler.ServeHTTP(w, r)
	})}
	b.do(t, http.MethodGet, "/assets/console.js", "", 200)
	b.do(t, http.MethodGet, "/cli/v1/sessions", "", 404)
	b.do(t, http.MethodPost, cliportal.BrowserSessionStoragePath, "", 404)
	for _, route := range []string{"/console", "/environments/" + routeTestEnvironment + "/revisions/7"} {
		req := gatewayTestRequest(http.MethodGet, ioriKindHost, route, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != cliportal.KindBrowserOrigin+route || w.Body.Len() != 0 {
			t.Fatal("CLI link did not preserve the exact page on the isolated origin")
		}
	}
	for _, path := range []string{"/console?state=bad", consoleTestPage + "request-rate/catalog", "/assets/console.js", cliportal.BrowserSessionStoragePath} {
		req := gatewayTestRequest(http.MethodGet, ioriKindHost, path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 404 || w.Header().Get("Location") != "" {
			t.Errorf("unexpected result for primary path %s: %d", path, w.Code)
		}
	}
}

func TestBrowserRuntimeRefusesPartialOrSharedProfiles(t *testing.T) {
	fixture, material, g, canonical := browserMaterialFixture(t)
	snapshot := canonical
	var readError error
	denied := func(g *Gateway) {
		t.Helper()
		if h, closeBrowser, err := material.publicHandler(g, func() ([]byte, error) { return []byte(snapshot), readError }); err == nil || h != nil || closeBrowser != nil {
			if closeBrowser != nil {
				closeBrowser()
			}
			t.Fatal("bad profile enabled browser or fell back to public API")
		}
	}
	denied(&Gateway{})
	for _, origin := range []string{"", ioriKindAudience, ioriKindAudience + ":444", "https://" + kanameKindHost, "https://" + g.hosts.Vault, "https://" + g.hosts.Registration} {
		t.Setenv(cliportal.BrowserOriginEnv, origin)
		denied(g)
	}
	t.Setenv(cliportal.BrowserOriginEnv, cliportal.KindBrowserOrigin)
	for _, id := range []string{runtimePrimaryID, runtimeRegistrationID, "", "oic-00000000000000009"} {
		raw := fixture.metricsGeneration(60)
		raw["browser.id"] = []byte(id)
		fixture.publish(raw)
		denied(g)
	}
	raw := fixture.metricsGeneration(70)
	raw["browser.id"] = []byte(consoleTestClient)
	fixture.publish(raw)
	for _, contents := range []string{
		strings.Replace(canonical, `"activeKey"`, `"activeKey":"v1","activeKey"`, 1),
		strings.Replace(canonical, `"clientId"`, `"ClientID"`, 1),
		strings.Replace(canonical, `"v2"`, `"missing"`, 1),
		strings.Replace(canonical, `"v1":`, `"v2":`, 1),
		strings.Replace(canonical, `"clientSecret":`, `"bad":`, 1),
		strings.Replace(canonical, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), 1),
	} {
		snapshot = contents
		denied(g)
	}
	snapshot = canonical
	readError = errors.New("Agent snapshot unavailable")
	denied(g)
}

func TestBrowserAPIDoesNotAdmitBrowserHeadersWithoutAuthenticatedPeer(t *testing.T) {
	profile, err := cliportal.NewBrowserProfile(consoleTestOrigin, cliportal.PostgresSessionBinding{
		InstallationID: "browser-installation", Issuer: "https://" + routeTestHosts.Kaname, Audience: "https://" + routeTestHosts.Primary, ClientID: consoleTestClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	reached := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("unverified caller reached API") })
	handler, err := BrowserAPI(*profile, reached, reached, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cliportal.BrowserSessionStoragePath, metricsPath, environments + "/" + routeTestEnvironment + "/resources"} {
		r := gatewayTestRequest(http.MethodGet, routeTestHosts.Primary, path, nil)
		if path != cliportal.BrowserSessionStoragePath {
			r.Header.Set("Authorization", "Bearer fixture")
			r.Header.Set(browserProfileHeader, browserProfileValue)
			r.Header.Set(metricsgrant.Header, "irrelevant")
		} else {
			r.Method = http.MethodPost
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatal("expected missing-peer denial")
		}
		if route, ok := Match(routeTestHosts, r); ok && path == cliportal.BrowserSessionStoragePath {
			t.Fatalf("session store publicly routed to %s", route.Name)
		}
	}
}
