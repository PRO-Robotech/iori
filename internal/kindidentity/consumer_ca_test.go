// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testConsumerIori    = "/api/v1/namespaces/prt-iori/secrets/iori-postgres-ca"
	testConsumerKaname  = "/api/v1/namespaces/prt-kaname/secrets/kaname-postgres-ca"
	testConsumerApprove = "/api/v1/namespaces/prt-kyverno/secrets/iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca"
	testConsumerCleanup = "/api/v1/namespaces/prt-kyverno/secrets/kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca"
	testConsumerServing = "/api/v1/namespaces/prt-openbao/secrets/openbao-serving-ca"
)

func TestProjectedPlatformTrust(t *testing.T) {
	_, originals := kindPKIProfileFixture(t, unifiedKindPKIProfile)
	receipt := trustManagerFixtureDigest(t, originals)
	_, fullCatalogue := kindPKIFixture(t)
	if _, err := projectedPlatformTrust(time.Now(), unifiedKindPKIProfile, func(key string) ([]byte, error) {
		if key == "openbao-pki.sha256" {
			return []byte(trustManagerFixtureDigest(t, fullCatalogue)), nil
		}
		return []byte(fullCatalogue[key]), nil
	}); err == nil {
		t.Fatal("accepted projections sealed under the full profile")
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]string)
		pin    string
	}{
		{"complete", nil, receipt},
		{"missing issuer not used by the Secret consumers", func(m map[string]string) { delete(m, "zot-server.ca.crt") }, receipt},
		{"missing database binding issuer", func(m map[string]string) { delete(m, kindD5BindingClientCA+".ca.crt") }, receipt},
		{"swapped issuer", func(m map[string]string) { m["kaname-server.ca.crt"] = m["zot-server.ca.crt"] }, receipt},
		{"trailing LF on unaltered certificate", func(m map[string]string) { m["kaname-server.ca.crt"] += "\n" }, receipt},
		{"noncanonical issuer with recomputed digest", func(m map[string]string) { m["kaname-server.ca.crt"] += "\n" }, "recompute"},
		{"noncanonical root with recomputed digest", func(m map[string]string) { m["root.crt"] += "\r\n" }, "recompute"},
		{"noncanonical anchor with recomputed digest", func(m map[string]string) { m["iori-postgres.anchor.crt"] += "\n" }, "recompute"},
		{"foreign digest", func(map[string]string) {}, strings.Repeat("0", 64)},
		{"absent digest", func(map[string]string) {}, ""},
		{"invalid anchors with matching digest", func(m map[string]string) { m["root.crt"] = m["kaname-server.ca.crt"] }, "recompute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := maps.Clone(originals)
			if tc.change != nil {
				tc.change(data)
			}
			pin := tc.pin
			if pin == "recompute" {
				pin = trustManagerFixtureDigest(t, data)
			}
			data["openbao-pki.sha256"] = pin
			got, err := projectedPlatformTrust(time.Now(), unifiedKindPKIProfile, func(key string) ([]byte, error) {
				if data[key] == "" {
					return nil, errors.New("private read error")
				}
				return []byte(data[key]), nil
			})
			if tc.change == nil {
				if err != nil || !maps.Equal(got, originals) {
					t.Fatalf("incorrect trust snapshot: %v", err)
				}
			} else if err == nil || got != nil || strings.Contains(err.Error(), "private read error") {
				t.Fatal("accepted or disclosed an invalid projection")
			}
		})
	}
}

func TestProjectedDatabasePlatformTrustRequiresLeaseClientCA(t *testing.T) {
	const leaseCA = "d5-lease-client.ca.crt"
	_, anchors := kindPKIProfileFixture(t, databaseKindPKIProfile)
	if anchors[leaseCA] == "" {
		t.Fatalf("test catalogue is missing %s", leaseCA)
	}
	receipt := trustManagerFixtureDigest(t, anchors)
	read := func(key string) ([]byte, error) {
		if key == "openbao-pki.sha256" {
			return []byte(receipt), nil
		}
		return []byte(anchors[key]), nil
	}
	now := time.Now()
	if got, err := projectedPlatformTrust(now, databaseKindPKIProfile, read); err != nil || !maps.Equal(got, anchors) {
		t.Fatalf("incorrect database trust snapshot: %v", err)
	}
	if _, err := projectedPlatformTrust(now, baseKindPKIProfile, read); err == nil {
		t.Fatal("base accepted a trust snapshot sealed for the database profile")
	}
	delete(anchors, leaseCA)
	if _, err := projectedPlatformTrust(now, databaseKindPKIProfile, read); err == nil {
		t.Fatalf("database accepted a trust snapshot without %s", leaseCA)
	}
}

func TestVerifiedConsumerCAProfile(t *testing.T) {
	_, anchors := kindPKIFixture(t)
	reads := map[string]int{}
	groups, err := verifiedConsumerCAProfile(time.Now(), baseKindPKIProfile, func(name string) ([]byte, error) {
		reads[name]++
		return []byte(anchors[name]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]struct{ field, anchor string }{
		testConsumerIori:    {"ca.crt", "iori-postgres.anchor.crt"},
		testConsumerKaname:  {"ca.crt", "kaname-postgres.anchor.crt"},
		testConsumerApprove: {"tls.crt", "kyverno-admission.ca.crt"},
		testConsumerCleanup: {"tls.crt", "kyverno-cleanup.ca.crt"},
		testConsumerServing: {"ca.crt", "openbao-server.ca.crt"},
	}
	for _, group := range groups {
		for _, secret := range group.secrets {
			path := consumerCAFixturePath(secret)
			entry, ok := expected[path]
			if !ok || secret.Metadata.Namespace != group.namespace || secret.Type != "Opaque" || !secret.Immutable ||
				!maps.Equal(secret.Metadata.Labels, map[string]string{"app.kubernetes.io/managed-by": "openbao-platform-controller"}) ||
				len(secret.Metadata.Annotations) != 0 || !maps.EqualFunc(secret.Data, projectedFiles{entry.field: []byte(anchors[entry.anchor])}, bytes.Equal) {
				t.Fatalf("unexpected public CA destination or content for %s", path)
			}
			delete(expected, path)
		}
	}
	wantReads := map[string]int{
		"root.crt": 1, "iori-postgres.ca.crt": 1, "iori-postgres.anchor.crt": 1,
		"kaname-postgres.ca.crt": 1, "kaname-postgres.anchor.crt": 1, "kyverno-admission.ca.crt": 1, "kyverno-cleanup.ca.crt": 1,
		"openbao-server.ca.crt": 1,
	}
	if len(expected) != 0 || !maps.Equal(reads, wantReads) {
		t.Fatal("incomplete public CA profile or unexpected trust inputs")
	}
	for _, tc := range []struct{ name, key, replacement string }{
		{"missing issuer", "kaname-postgres.ca.crt", ""},
		{"foreign PostgreSQL issuer", "iori-postgres.ca.crt", "kaname-postgres.ca.crt"},
		{"wrong same-key anchor", "kaname-postgres.anchor.crt", "iori-postgres.anchor.crt"},
		{"non-self-signed PostgreSQL anchor", "kaname-postgres.anchor.crt", "kaname-postgres.ca.crt"},
		{"foreign Kyverno issuer", "kyverno-cleanup.ca.crt", "kyverno-admission.ca.crt"},
		{"wrong platform root", "root.crt", "kyverno-admission.ca.crt"},
		{"missing OpenBao serving issuer", "openbao-server.ca.crt", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groups, err := verifiedConsumerCAProfile(time.Now(), baseKindPKIProfile, func(name string) ([]byte, error) {
				if name == tc.key {
					if tc.replacement == "" {
						return nil, errors.New("sensitive fixture read error")
					}
					name = tc.replacement
				}
				return []byte(anchors[name]), nil
			})
			if err == nil || len(groups) != 0 || strings.Contains(err.Error(), "sensitive fixture read error") {
				t.Fatal("unverified CA inputs were accepted or exposed")
			}
		})
	}
}

func TestDatabaseConsumerCAUsesOnlySealedPublicRoot(t *testing.T) {
	_, anchors := kindPKIProfileFixture(t, databaseKindPKIProfile)
	groups, err := verifiedConsumerCAProfile(time.Now(), databaseKindPKIProfile, func(name string) ([]byte, error) {
		return []byte(anchors[name]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	groups[len(groups)-1].beforeCreate = func(context.Context) error { return nil }
	f, api := newConsumerCAFixture(t, groups)
	const path = "/api/v1/namespaces/prt-cnpg/secrets/iori-cnpg-server-ca"
	for range 2 {
		if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ca := f.secrets[path]
	if len(f.secrets) != 6 || !ca.Immutable || ca.Type != "Opaque" || len(ca.Data) != 1 ||
		string(ca.Data["ca.crt"]) != anchors["root.crt"] || strings.Count(strings.Join(f.requests, "\n"), "PATCH "+path) != 1 {
		t.Fatal("tenant CNPG server CA must be the immutable, once-published trust-manager root")
	}
}

func TestReconcileConsumerCAsCreatesExactObjectsThenReadsOnly(t *testing.T) {
	groups := consumerCAFixtureGroups(t)
	f, api := newConsumerCAFixture(t, groups)
	if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	first := append([]string(nil), f.requests...)
	f.requests = nil
	f.mu.Unlock()
	if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var firstCalls, replayCalls []string
	for _, group := range groups {
		namespaceCall := "GET /api/v1/namespaces/" + group.namespace
		firstCalls, replayCalls = append(firstCalls, namespaceCall), append(replayCalls, namespaceCall)
		for _, secret := range group.secrets {
			path := consumerCAFixturePath(secret)
			firstCalls = append(firstCalls, "GET "+path, "PATCH "+path, "GET "+path)
			replayCalls = append(replayCalls, "GET "+path)
		}
	}
	if len(f.secrets) != 5 || !reflect.DeepEqual(first, firstCalls) || !reflect.DeepEqual(f.requests, replayCalls) {
		t.Fatalf("unexpected first or repeat reconciliation calls: %v / %v", first, f.requests)
	}
}

func TestReconcileConsumerCAsSkipsAbsentAndTerminatingNamespaces(t *testing.T) {
	groups := consumerCAFixtureGroups(t)
	f, api := newConsumerCAFixture(t, groups)
	f.mu.Lock()
	delete(f.phases, "prt-iori")
	f.phases["prt-kaname"] = "Terminating"
	f.mu.Unlock()
	if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.secrets) != 3 || f.secrets[testConsumerApprove].Metadata.UID == "" || f.secrets[testConsumerCleanup].Metadata.UID == "" ||
		len(f.requests) != 13 || strings.Contains(strings.Join(f.requests, " "), testConsumerIori) ||
		strings.Contains(strings.Join(f.requests, " "), testConsumerKaname) {
		t.Fatalf("unexpected calls for excluded namespaces: %v", f.requests)
	}
}

func TestReconcileConsumerCAsRejectsDriftAndContinuesAfterPermissionDenials(t *testing.T) {
	groups := consumerCAFixtureGroups(t)
	f, api := newConsumerCAFixture(t, groups)
	f.mu.Lock()
	f.secrets[testConsumerIori] = consumerCAFixtureExisting(f.expected[testConsumerIori])
	foreign := f.secrets[testConsumerIori]
	foreign.Metadata.Labels = map[string]string{"app.kubernetes.io/managed-by": "foreign"}
	foreign.Data = projectedFiles{"ca.crt": []byte("private fixture value")}
	f.secrets[testConsumerIori] = foreign
	f.getStatus[testConsumerKaname] = http.StatusForbidden
	f.results[testConsumerApprove] = consumerCAFixtureResult{status: http.StatusForbidden}
	f.mu.Unlock()
	err := api.reconcileConsumerCAs(t.Context(), groups)
	if err == nil || !strings.Contains(err.Error(), "prt-iori/iori-postgres-ca") || !strings.Contains(err.Error(), "prt-kaname/kaname-postgres-ca") ||
		!strings.Contains(err.Error(), "prt-kyverno/iori-kyverno-svc") || strings.Contains(err.Error(), "private fixture value") ||
		strings.Contains(err.Error(), "synthetic-projected-token") {
		t.Fatalf("unexpected reconciliation result %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[testConsumerCleanup].Metadata.UID == "" || len(f.secrets) != 3 ||
		strings.Contains(strings.Join(f.requests, " "), "PATCH "+testConsumerIori) ||
		strings.Contains(strings.Join(f.requests, " "), "PATCH "+testConsumerKaname) {
		t.Fatalf("partial failure caused unexpected writes: %v", f.requests)
	}
}

func TestReconcileConsumerServingCAChecksOnlyBeforeCreation(t *testing.T) {
	groups := consumerCAFixtureGroups(t)
	f, api := newConsumerCAFixture(t, groups)
	calls, active := 0, false
	groups[len(groups)-1].beforeCreate = func(context.Context) error {
		calls++
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.secrets) != 4 || strings.Contains(strings.Join(f.requests, " "), "PATCH "+testConsumerServing) {
			t.Fatal("the serving probe delayed another destination or ran after a write")
		}
		if !active {
			return errors.New("verified serving health is unavailable")
		}
		return nil
	}
	if err := api.reconcileConsumerCAs(t.Context(), groups); err == nil || !strings.Contains(err.Error(), "prt-openbao/openbao-serving-ca") || calls != 1 {
		t.Fatalf("failed health did not withhold just the serving CA: %v", err)
	}
	active = true
	if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil || calls != 2 {
		t.Fatalf("a confirmed health check did not create the serving CA: %v", err)
	}
	active = false
	if err := api.reconcileConsumerCAs(t.Context(), groups); err != nil || calls != 2 {
		t.Fatalf("a matching immutable serving CA performed another probe or update: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.secrets) != 5 || strings.Count(strings.Join(f.requests, " "), "PATCH "+testConsumerServing) != 1 {
		t.Fatal("serving CA reconciliation issued an unexpected write")
	}
}

func TestReconcileConsumerCAConfirmsAmbiguousWritesAndRejectsReplacement(t *testing.T) {
	groups := consumerCAFixtureGroups(t)
	for _, tc := range []struct {
		name      string
		result    consumerCAFixtureResult
		wantError string
	}{
		{"lost successful response", consumerCAFixtureResult{status: http.StatusServiceUnavailable, commit: true}, ""},
		{"conflict with identical creation", consumerCAFixtureResult{status: http.StatusConflict, commit: true}, ""},
		{"conflict without an object", consumerCAFixtureResult{status: http.StatusConflict}, "could not confirm"},
		{"permission denial with matching concurrent object", consumerCAFixtureResult{status: http.StatusForbidden, commit: true}, "did not create"},
		{"unexpected update instead of creation", consumerCAFixtureResult{status: http.StatusOK, commit: true}, "did not create"},
		{"created object replaced before GET", consumerCAFixtureResult{status: http.StatusCreated, commit: true, replace: true}, "identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, api := newConsumerCAFixture(t, groups)
			f.mu.Lock()
			f.results[testConsumerIori] = tc.result
			f.mu.Unlock()
			err := api.reconcileConsumerCA(t.Context(), groups[0].secrets[0], nil)
			if tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("unexpected apply result %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			expected := []string{"GET " + testConsumerIori, "PATCH " + testConsumerIori, "GET " + testConsumerIori}
			if !reflect.DeepEqual(f.requests, expected) {
				t.Fatalf("unexpected calls during ambiguous write recovery: %v", f.requests)
			}
		})
	}
}

func consumerCAFixtureGroups(t *testing.T) []consumerCAGroup {
	t.Helper()
	_, anchors := kindPKIFixture(t)
	groups, err := verifiedConsumerCAProfile(time.Now(), baseKindPKIProfile, func(name string) ([]byte, error) {
		return []byte(anchors[name]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	groups[len(groups)-1].beforeCreate = func(context.Context) error { return nil }
	return groups
}

type consumerCAFixtureResult struct {
	status  int
	commit  bool
	replace bool
}

type consumerCAFixture struct {
	t         *testing.T
	mu        sync.Mutex
	phases    map[string]string
	getStatus map[string]int
	results   map[string]consumerCAFixtureResult
	expected  map[string]cnpgPublicSecret
	secrets   map[string]cnpgPublicSecret
	requests  []string
}

func newConsumerCAFixture(t *testing.T, groups []consumerCAGroup) (*consumerCAFixture, *kubernetesAPI) {
	t.Helper()
	f := &consumerCAFixture{
		t: t, phases: map[string]string{}, expected: map[string]cnpgPublicSecret{}, secrets: map[string]cnpgPublicSecret{},
		getStatus: map[string]int{}, results: map[string]consumerCAFixtureResult{},
	}
	for _, group := range groups {
		f.phases[group.namespace] = "Active"
		for _, secret := range group.secrets {
			f.expected[consumerCAFixturePath(secret)] = secret
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := &kubernetesAPI{client: server.Client(), origin: *origin,
		projectedToken: func() (string, error) { return "synthetic-projected-token", nil }}
	return f, api
}

func consumerCAFixturePath(secret cnpgPublicSecret) string {
	return "/api/v1/namespaces/" + secret.Metadata.Namespace + "/secrets/" + secret.Metadata.Name
}

func consumerCAFixtureExisting(secret cnpgPublicSecret) cnpgPublicSecret {
	secret.Metadata.UID = "observed-" + secret.Metadata.Name
	secret.Metadata.ResourceVersion = "1"
	return secret
}

func (f *consumerCAFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	f.requests = append(f.requests, r.Method+" "+path)
	if r.Header.Get("Authorization") != "Bearer synthetic-projected-token" ||
		(r.Method == http.MethodGet && r.URL.RawQuery != "") {
		f.t.Error("unexpected issuer reconciliation credential or query")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		f.serveGET(w, path)
		return
	}
	want, allowed := f.expected[path]
	if r.Method != http.MethodPatch || !allowed ||
		r.Header.Get("Content-Type") != "application/apply-patch+yaml" || r.URL.RawQuery != "fieldManager=iori-openbao-platform" {
		f.t.Errorf("unexpected request %s to %s", r.Method, path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		f.t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	expected, _ := json.Marshal(map[string]any{
		"apiVersion": want.APIVersion, "kind": want.Kind, "type": want.Type, "immutable": true, "data": want.Data,
		"metadata": map[string]any{"name": want.Metadata.Name, "namespace": want.Metadata.Namespace, "labels": want.Metadata.Labels},
	})
	var expectedPatch map[string]any
	_ = json.Unmarshal(expected, &expectedPatch)
	if !reflect.DeepEqual(patch, expectedPatch) {
		f.t.Error("the apply document differs from the fixed public CA Secret")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	result, set := f.results[path]
	if !set {
		result = consumerCAFixtureResult{status: http.StatusCreated, commit: true}
	}
	created := consumerCAFixtureExisting(want)
	if result.commit {
		saved := created
		if result.replace {
			saved.Metadata.UID = "replacement"
		}
		f.secrets[path] = saved
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(result.status)
	if result.status == http.StatusCreated {
		_ = json.NewEncoder(w).Encode(created)
	}
}

func (f *consumerCAFixture) serveGET(w http.ResponseWriter, path string) {
	if status := f.getStatus[path]; status != 0 {
		w.WriteHeader(status)
		return
	}
	if _, allowed := f.expected[path]; allowed {
		if saved, exists := f.secrets[path]; exists {
			writeBaoFixtureJSON(w, saved)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	switch path {
	case "/api/v1/namespaces/prt-cnpg", "/api/v1/namespaces/prt-iori", "/api/v1/namespaces/prt-kaname", "/api/v1/namespaces/prt-kyverno", "/api/v1/namespaces/prt-openbao":
		name := strings.TrimPrefix(path, "/api/v1/namespaces/")
		if phase, exists := f.phases[name]; exists {
			writeBaoFixtureJSON(w, map[string]any{"apiVersion": "v1", "kind": "Namespace",
				"metadata": map[string]string{"name": name, "uid": fmt.Sprintf("%s-namespace", name), "resourceVersion": "1"},
				"status":   map[string]string{"phase": phase},
			})
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	default:
		f.t.Errorf("unexpected public CA lookup %s", path)
		w.WriteHeader(http.StatusBadRequest)
	}
}
