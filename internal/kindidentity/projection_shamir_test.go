// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func shamirAdmissionFixture(t *testing.T) map[string]map[string]any {
	t.Helper()
	content, err := os.ReadFile("../../deploy/platform/openbao/templates/shamir-materials.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, manifest, found := strings.Cut(string(content), "apiVersion: "+shamirAdmissionAPI)
	if !found {
		t.Fatal("the OpenBao chart has no admission policy")
	}
	decoder := yaml.NewDecoder(strings.NewReader("apiVersion: " + shamirAdmissionAPI + manifest))
	objects := make(map[string]map[string]any)
	for _, path := range []string{shamirPolicyPath, shamirBindingPath} {
		var object map[string]any
		if err := decoder.Decode(&object); err != nil {
			t.Fatal(err)
		}
		metadata := object["metadata"].(map[string]any)
		metadata["uid"], metadata["resourceVersion"], metadata["generation"] = "fixture-"+object["kind"].(string), "10", 3
		metadata["annotations"] = map[string]string{"meta.helm.sh/release-name": "openbao", "meta.helm.sh/release-namespace": openBaoNamespace}
		metadata["labels"] = map[string]string{"app.kubernetes.io/managed-by": "Helm"}
		if path == shamirPolicyPath {
			object["status"] = map[string]any{"observedGeneration": 3, "typeChecking": map[string]any{}}
		}
		objects[path] = object
	}
	return objects
}

func writeShamirAdmissionFixture(w http.ResponseWriter, code int, object map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(object)
}

func shamirDenialFixture(cause string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Forbidden", "code": http.StatusForbidden,
		"details": map[string]any{
			"name": shamirName, "kind": "secrets", "causes": []any{map[string]any{"message": cause}},
		},
	}
}

func requireShamirDryRun(t *testing.T, req *http.Request) {
	t.Helper()
	var request projectionSecret
	if req.Method != http.MethodPatch || req.URL.Path != shamirPath || req.URL.RawQuery != "dryRun=All&fieldManager="+shamirFieldManager ||
		req.Header.Get("Content-Type") != "application/apply-patch+yaml" || json.NewDecoder(req.Body).Decode(&request) != nil ||
		request.APIVersion != "v1" || request.Kind != "Secret" || request.Type != "Opaque" ||
		request.Metadata.Name != shamirName || request.Metadata.Namespace != openBaoNamespace ||
		len(request.Data) != 0 || request.Immutable ||
		!maps.Equal(request.Metadata.Labels, map[string]string{shamirOwnerLabel: shamirOwner}) ||
		!maps.Equal(request.Metadata.Annotations, map[string]string{shamirVersion: "admission-probe"}) {
		t.Error("Shamir dry run differs from the exact empty reservation beyond its format")
	}
}

func TestShamirAdmissionCurrentRulesAndNativeDenial(t *testing.T) {
	for _, tc := range []struct {
		name       string
		probeCalls int
		edit       func(map[string]map[string]any)
		code       int
		cause      string
		change     bool
	}{
		{"matches chart and native denial", 1, nil, http.StatusForbidden, shamirAdmissionDeny, false},
		{"accepted probe", 1, nil, http.StatusCreated, shamirAdmissionDeny, false},
		{"plain authorization denial", 1, nil, http.StatusForbidden, "authorization denied", false},
		{"wrong binding denial", 1, nil, http.StatusForbidden, strings.Replace(shamirAdmissionDeny, "with binding '"+shamirAdmissionName, "with binding 'wrong", 1), false},
		{"wrong validation expression", 1, nil, http.StatusForbidden, strings.Replace(shamirAdmissionDeny, "only an empty writable", "only the exact", 1), false},
		{"binding changed during probe", 1, nil, http.StatusForbidden, shamirAdmissionDeny, true},
		{"missing binding", 0, func(objects map[string]map[string]any) { delete(objects, shamirBindingPath) }, 0, "", false},
		{"binding weakened", 0, func(objects map[string]map[string]any) {
			objects[shamirBindingPath]["spec"].(map[string]any)["validationActions"] = []string{"Warn"}
		}, 0, "", false},
		{"policy weakened", 0, func(objects map[string]map[string]any) {
			objects[shamirPolicyPath]["spec"].(map[string]any)["failurePolicy"] = "Ignore"
		}, 0, "", false},
		{"stale typecheck", 0, func(objects map[string]map[string]any) {
			objects[shamirPolicyPath]["status"].(map[string]any)["observedGeneration"] = 2
		}, 0, "", false},
		{"typecheck warnings", 0, func(objects map[string]map[string]any) {
			objects[shamirPolicyPath]["status"].(map[string]any)["typeChecking"] = map[string]any{"expressionWarnings": []any{map[string]any{"warning": "invalid"}}}
		}, 0, "", false},
		{"wrong Helm owner", 0, func(objects map[string]map[string]any) {
			objects[shamirBindingPath]["metadata"].(map[string]any)["annotations"].(map[string]string)["meta.helm.sh/release-name"] = "other"
		}, 0, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := shamirAdmissionFixture(t)
			if tc.edit != nil {
				tc.edit(objects)
			}
			calls := make(chan struct{}, 2)
			var mu sync.Mutex
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if req.Method == http.MethodPatch {
					requireShamirDryRun(t, req)
					calls <- struct{}{}
					if tc.change {
						objects[shamirBindingPath]["metadata"].(map[string]any)["resourceVersion"] = "11"
					}
					writeShamirAdmissionFixture(w, tc.code, shamirDenialFixture(tc.cause))
					return
				}
				if object := objects[req.URL.Path]; req.Method == http.MethodGet && object != nil && req.URL.RawQuery == "" {
					writeShamirAdmissionFixture(w, http.StatusOK, object)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer server.Close()
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := kubernetesAPI{client: server.Client(), origin: *origin}
			probe, err := shamirReservation("admission-probe")
			if err != nil {
				t.Fatal(err)
			}
			if err := api.checkShamirAdmission(t.Context(), probe); (err == nil) != strings.HasPrefix(tc.name, "matches") {
				t.Fatalf("unexpected check result: %v", err)
			}
			if len(calls) != tc.probeCalls {
				t.Fatalf("sent %d admission checks, expected %d", len(calls), tc.probeCalls)
			}
		})
	}
}

func TestShamirAdmissionFailureCannotCreateReservation(t *testing.T) {
	fixture, bao, api := newShamirFixture(t)
	delete(fixture.admission, shamirBindingPath)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := bao.start(ctx, api, func() (initialSetup, error) {
		return func(context.Context, string) error { t.Fatal("unexpected foundation setup"); return nil }, nil
	})
	fixture.checkError(t, err, "OpenBao Shamir admission did not become active")
	fixture.checkEvents(t, nil)
}
