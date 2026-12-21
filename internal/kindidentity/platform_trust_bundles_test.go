// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

func TestPlatformTrustPlanMatchesPinnedProfilesAndBundleKeys(t *testing.T) {
	for _, profile := range []kindPKIProfile{unifiedKindPKIProfile, databaseKindPKIProfile} {
		distribution := fixtureTrustDistribution(profile)
		distribution["root.crt"] = []string{"prt-iori", "prt-kaname", "prt-oci-publish", "prt-openbao", "prt-zot"}
		raw, err := json.Marshal(distribution)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := parsePlatformTrustPlan(raw, profile)
		if err != nil || len(plan) != len(distribution) {
			t.Fatalf("got %d Bundles for profile %d: %v", len(plan), profile, err)
		}
		specs := make(map[string]map[string]any, len(plan))
		for _, bundle := range plan {
			specs[bundle.name] = bundle.spec
		}
		for _, tc := range []struct{ name, source, target string }{
			{"trust-openbao-root", "root.crt", "ca.crt"},
			{"bao-certificates-trust", "kaname-postgres.ca.crt", "kaname-postgres.ca.crt"},
			{"trust-kaname-postgres-anchor", "kaname-postgres.anchor.crt", "ca.crt"},
			{"trust-iori-postgres-anchor", "iori-postgres.anchor.crt", "ca.crt"},
			{"trust-openbao-server", "openbao-server.ca.crt", "ca.crt"},
		} {
			spec := specs[tc.name]
			if spec == nil {
				t.Fatalf("missing Bundle %s", tc.name)
			}
			source := spec["sources"].([]any)[0].(map[string]any)["configMap"].(map[string]any)
			target := spec["target"].(map[string]any)
			selector := target["namespaceSelector"].(map[string]any)["matchExpressions"].([]any)[0].(map[string]any)
			expected := distribution[tc.source].([]string)
			namespaces := make([]any, 0, len(expected))
			for _, namespace := range expected {
				namespaces = append(namespaces, namespace)
			}
			if source["name"] != "openbao-trust-source" || source["key"] != tc.source ||
				target["configMap"].(map[string]any)["key"] != tc.target || selector["key"] != "kubernetes.io/metadata.name" ||
				selector["operator"] != "In" || !reflect.DeepEqual(selector["values"], namespaces) {
				t.Fatalf("wrong source, target or selector for %s: %v", tc.name, spec)
			}
		}
	}
}

func TestPlatformTrustPlanRejectsInvalidDistribution(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any) []byte
	}{
		{"missing key", func(plan map[string]any) []byte { delete(plan, "root.crt"); return nil }},
		{"substituted key", func(plan map[string]any) []byte {
			plan["wrong.ca.crt"] = plan["root.crt"]
			delete(plan, "root.crt")
			return nil
		}},
		{"empty plan", func(map[string]any) []byte { return []byte("{}") }},
		{"duplicate key", func(plan map[string]any) []byte {
			raw, _ := json.Marshal(plan)
			return append([]byte(`{"root.crt":["prt-openbao"],`), raw[1:]...)
		}},
		{"duplicate namespace", func(plan map[string]any) []byte {
			plan["root.crt"] = []string{"prt-openbao", "prt-openbao"}
			return nil
		}},
		{"unknown platform namespace", func(plan map[string]any) []byte {
			plan["root.crt"] = []string{"prt-openbao", "prt-foreign"}
			return nil
		}},
		{"wildcard namespace", func(plan map[string]any) []byte {
			plan["root.crt"] = []string{"prt-openbao", "prt-*"}
			return nil
		}},
		{"empty namespace set", func(plan map[string]any) []byte { plan["root.crt"] = []string{}; return nil }},
		{"unprojected catalogue key", func(plan map[string]any) []byte { plan["root.crt"] = []string{"prt-iori"}; return nil }},
		{"non-string namespace", func(plan map[string]any) []byte { plan["root.crt"] = []any{"prt-openbao", 42}; return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			distribution := fixtureTrustDistribution(unifiedKindPKIProfile)
			raw := tc.mutate(distribution)
			if raw == nil {
				var err error
				raw, err = json.Marshal(distribution)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := parsePlatformTrustPlan(raw, unifiedKindPKIProfile); err == nil {
				t.Fatal("invalid trust distribution was accepted")
			}
		})
	}
}

func fixtureTrustDistribution(profile kindPKIProfile) map[string]any {
	plan := make(map[string]any)
	for _, key := range platformTrustKeys(profile) {
		plan[key] = []string{openBaoNamespace}
	}
	return plan
}

func TestPlatformTrustBundlesCompletesIncompleteInventoryAndRepeatsReadsOnly(t *testing.T) {
	f, api, plan := newPlatformTrustBundleFixture(t)
	f.bundles[plan[1].path()] = fixtureTrustBundle(plan[1], f.ownerUID)
	for range 2 {
		if err := api.verifyPlatformTrustBundles(t.Context(), plan); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range plan {
		path := want.path()
		calls := f.bundleCalls(path)
		expected := []string{http.MethodGet, http.MethodPatch, http.MethodGet, http.MethodGet}
		if i == 1 {
			expected = []string{http.MethodGet, http.MethodGet}
		}
		if !reflect.DeepEqual(calls, expected) {
			t.Fatalf("%s called %v, expected %v", want.name, calls, expected)
		}
	}
}

func TestPlatformTrustBundlesFailsBeforeAnyWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*platformTrustBundleFixture, platformTrustBundle)
		want   string
	}{
		{"absent webhook", func(f *platformTrustBundleFixture, _ platformTrustBundle) { f.webhook = nil }, "read the trust-manager validating webhook"},
		{"pending CA injection", func(f *platformTrustBundleFixture, _ platformTrustBundle) {
			delete(f.webhookClient(), "caBundle")
		}, "registration or CA injection"},
		{"ignored webhook failure", func(f *platformTrustBundleFixture, _ platformTrustBundle) {
			f.webhook["webhooks"].([]any)[0].(map[string]any)["failurePolicy"] = "Ignore"
		}, "registration or CA injection"},
		{"missing owner", func(f *platformTrustBundleFixture, _ platformTrustBundle) { f.ownerUID = "" }, "read the OpenBao trust Bundle owner"},
		{"malformed owner UID", func(f *platformTrustBundleFixture, _ platformTrustBundle) { f.ownerUID = "invalid" }, "invalid Helm owner"},
		{"terminating owner", func(f *platformTrustBundleFixture, _ platformTrustBundle) { f.ownerDeleting = true }, "invalid Helm owner"},
		{"owner replaced before creating", func(f *platformTrustBundleFixture, _ platformTrustBundle) { f.changeOwnerOnRead = 2 }, "owner changed"},
		{"different live owner UID", func(f *platformTrustBundleFixture, bundle platformTrustBundle) {
			f.bundles[bundle.path()] = fixtureTrustBundle(bundle, publicationFixtureUID(72))
		}, "unexpected OpenBao trust Bundle owner"},
		{"foreign manager", func(f *platformTrustBundleFixture, bundle platformTrustBundle) {
			f.bundles[bundle.path()] = fixtureTrustBundle(bundle, f.ownerUID)
			meta := f.bundles[bundle.path()]["metadata"].(map[string]any)
			meta["labels"] = map[string]any{trustManagedByLabel: "Helm"}
		}, "unexpected OpenBao trust Bundle owner"},
		{"terminating Bundle", func(f *platformTrustBundleFixture, bundle platformTrustBundle) {
			f.bundles[bundle.path()] = fixtureTrustBundle(bundle, f.ownerUID)
			f.bundles[bundle.path()]["metadata"].(map[string]any)["deletionTimestamp"] = "2026-12-21T00:00:00Z"
		}, "invalid OpenBao trust Bundle identity"},
		{"widened Bundle selector", func(f *platformTrustBundleFixture, bundle platformTrustBundle) {
			f.bundles[bundle.path()] = fixtureTrustBundle(newPlatformTrustBundle("openbao-server.ca.crt",
				[]any{openBaoNamespace, "prt-zot"}), f.ownerUID)
		}, "differs from the installed trust distribution"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, api, plan := newPlatformTrustBundleFixture(t)
			tc.mutate(f, plan[1])
			if err := api.verifyPlatformTrustBundles(t.Context(), plan); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
			for _, bundle := range plan {
				for _, call := range f.bundleCalls(bundle.path()) {
					if call != http.MethodGet {
						t.Fatalf("unexpected operation %s against %s", call, bundle.name)
					}
				}
			}
		})
	}
}

func TestPlatformTrustBundleConfirmsExactResultWithoutReplayingApply(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		fail bool
	}{
		{"lost response", "lost", false},
		{"matching conflict", "conflict", false},
		{"foreign conflict", "foreign conflict", true},
		{"unavailable webhook", "unavailable", true},
		{"changed Bundle UID", "replaced UID", true},
		{"unexpected UPDATE success", "update", true},
		{"admission denies UPDATE race", "denied", true},
		{"owner replaced after creation", "replaced owner", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, api, plan := newPlatformTrustBundleFixture(t)
			want := plan[0]
			f.patchMode = tc.mode
			if err := api.verifyPlatformTrustBundles(t.Context(), plan[:1]); (err != nil) != tc.fail {
				t.Fatalf("unexpected reconciliation result: %v", err)
			}
			expected := []string{http.MethodGet, http.MethodPatch, http.MethodGet}
			if tc.mode == "update" || tc.mode == "denied" {
				expected = expected[:2]
			}
			if calls := f.bundleCalls(want.path()); !reflect.DeepEqual(calls, expected) {
				t.Fatalf("called %v, expected %v", calls, expected)
			}
		})
	}
}

type platformTrustBundleFixture struct {
	t                 *testing.T
	mu                sync.Mutex
	webhook           map[string]any
	ownerUID          string
	ownerDeleting     bool
	ownerReads        int
	changeOwnerOnRead int
	bundles           map[string]map[string]any
	plan              map[string]platformTrustBundle
	calls             map[string][]string
	patchMode         string
}

func newPlatformTrustBundleFixture(t *testing.T) (*platformTrustBundleFixture, *kubernetesAPI, []platformTrustBundle) {
	t.Helper()
	plan := []platformTrustBundle{
		newPlatformTrustBundle("root.crt", []any{openBaoNamespace}),
		newPlatformTrustBundle("openbao-server.ca.crt", []any{openBaoNamespace}),
		newPlatformTrustBundle("kaname-postgres.ca.crt", []any{openBaoNamespace}),
	}
	f := &platformTrustBundleFixture{
		t: t, ownerUID: publicationFixtureUID(71), webhook: fixtureTrustWebhook(),
		bundles: make(map[string]map[string]any), plan: make(map[string]platformTrustBundle),
		calls: make(map[string][]string),
	}
	for _, bundle := range plan {
		f.plan[bundle.path()] = bundle
	}
	origin := url.URL{Scheme: "https", Host: "kubernetes.invalid"}
	return f, &kubernetesAPI{origin: origin, client: &http.Client{Transport: f}}, plan
}

func fixtureTrustHelmMetadata(name, uid, namespace, release string) map[string]any {
	return map[string]any{
		"name": name, "uid": uid, "resourceVersion": "1", "labels": map[string]any{trustManagedByLabel: "Helm"},
		"annotations": map[string]any{releaseOwner: release, "meta.helm.sh/release-namespace": namespace},
	}
}

func fixtureTrustWebhook() map[string]any {
	meta := fixtureTrustHelmMetadata(trustWebhookName, publicationFixtureUID(70), trustManagerNamespace, trustWebhookName)
	meta["annotations"].(map[string]any)["cert-manager.io/inject-ca-from-secret"] = "prt-trust-manager/trust-manager-tls"
	return map[string]any{
		"apiVersion": trustWebhookAPI, "kind": "ValidatingWebhookConfiguration", "metadata": meta,
		"webhooks": []any{map[string]any{
			"name": "trust.cert-manager.io", "failurePolicy": "Fail", "sideEffects": "None",
			"admissionReviewVersions": []any{"v1"}, "objectSelector": map[string]any{},
			"rules": []any{map[string]any{
				"apiGroups": []any{"trust.cert-manager.io"}, "apiVersions": []any{"v1alpha1"},
				"operations": []any{"CREATE", "UPDATE"}, "resources": []any{"bundles"}, "scope": "*",
			}},
			"clientConfig": map[string]any{
				"caBundle": "Y2E=", "service": map[string]any{
					"namespace": trustManagerNamespace, "name": trustWebhookName, "port": 443,
					"path": "/validate-trust-cert-manager-io-v1alpha1-bundle",
				},
			},
		}},
	}
}

func fixtureTrustBundle(want platformTrustBundle, ownerUID string) map[string]any {
	object := want.document(ownerUID)
	meta := object["metadata"].(map[string]any)
	meta["uid"], meta["resourceVersion"] = publicationFixtureUID(73), "10"
	object["status"] = map[string]any{"conditions": []any{}}
	return object
}

func (f *platformTrustBundleFixture) webhookClient() map[string]any {
	return f.webhook["webhooks"].([]any)[0].(map[string]any)["clientConfig"].(map[string]any)
}

func (f *platformTrustBundleFixture) bundleCalls(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls[path]...)
}

func (f *platformTrustBundleFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := request.URL.Path
	f.calls[path] = append(f.calls[path], request.Method)
	var object map[string]any
	status := http.StatusOK
	switch {
	case path == trustWebhookPath && request.Method == http.MethodGet:
		object = f.webhook
	case path == trustBundleOwnerPath && request.Method == http.MethodGet:
		f.ownerReads++
		if f.ownerReads == f.changeOwnerOnRead {
			f.ownerUID = publicationFixtureUID(74)
		}
		if f.ownerUID != "" {
			meta := fixtureTrustHelmMetadata(trustBundleOwnerName, f.ownerUID, openBaoNamespace, "openbao")
			if f.ownerDeleting {
				meta["deletionTimestamp"] = "2026-12-21T00:00:00Z"
			}
			object = map[string]any{"apiVersion": trustBundleOwnerAPI, "kind": "ClusterRole", "metadata": meta}
		}
	case f.plan[path].name != "" && request.Method == http.MethodGet:
		object = f.bundles[path]
	case f.plan[path].name != "" && request.Method == http.MethodPatch:
		if err := f.checkBundleApply(request); err != nil {
			f.t.Error(err)
			return nil, err
		}
		want := f.plan[path]
		object, status = fixtureTrustBundle(want, f.ownerUID), http.StatusCreated
		f.bundles[path] = object
		switch f.patchMode {
		case "lost":
			return nil, errors.New("lost create response")
		case "conflict":
			status = http.StatusConflict
		case "foreign conflict":
			status = http.StatusConflict
			f.bundles[path] = fixtureTrustBundle(want, publicationFixtureUID(75))
		case "unavailable":
			status = http.StatusInternalServerError
			delete(f.bundles, path)
		case "replaced UID":
			f.bundles[path] = fixtureTrustBundle(want, f.ownerUID)
			f.bundles[path]["metadata"].(map[string]any)["uid"] = publicationFixtureUID(76)
		case "update":
			status = http.StatusOK
		case "denied":
			status = http.StatusForbidden
		case "replaced owner":
			f.ownerUID = publicationFixtureUID(77)
		}
	default:
		err := fmt.Errorf("unexpected Kubernetes request: %s %s", request.Method, path)
		f.t.Error(err)
		return nil, err
	}
	if object == nil && status == http.StatusOK {
		status = http.StatusNotFound
	}
	raw, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		Request: request, StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)),
		Header: http.Header{"Content-Type": {"application/json"}},
	}, nil
}

func (f *platformTrustBundleFixture) checkBundleApply(request *http.Request) error {
	path := request.URL.Path
	calls := f.calls[path]
	if len(calls) < 2 || calls[len(calls)-2] != http.MethodGet || f.bundles[path] != nil ||
		request.URL.RawQuery != "fieldManager=iori-openbao-trust" || request.Header.Get("Content-Type") != "application/apply-patch+yaml" {
		return fmt.Errorf("unexpected Bundle apply request at %s after %v", path, calls)
	}
	raw, err := io.ReadAll(request.Body)
	if err != nil {
		return err
	}
	document, err := nativecreate.DecodeObject(raw)
	if err != nil || !reflect.DeepEqual(document, f.plan[path].document(f.ownerUID)) {
		return fmt.Errorf("unexpected Bundle apply payload at %s: %s", path, raw)
	}
	return nil
}
