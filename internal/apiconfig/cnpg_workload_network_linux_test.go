//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func networkIntentFixture() cnpgNetworkIntent {
	return cnpgNetworkIntent{
		Scope: workloaddelivery.Scope{InstallationID: "iori-kind", ClusterID: "kind", AccountID: "acc0123456789abcdefg",
			ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", ComponentID: "worker",
			NamespaceUID: "42000000-0000-4000-8000-000000000002", ServiceAccountUID: "43000000-0000-4000-8000-000000000003",
			ProfileID: "profile", ProfileDigest: "sha256:" + strings.Repeat("1", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("2", 64),
			AssignmentGeneration: "1", Revision: "4"},
		ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001",
		Bindings: []cnpgNetworkBinding{{Selector: referencemeta.DatabaseWorkloadSelector{Slot: "DATABASE_URL", SourceID: "dbord", Version: "v1", Key: "dsn"},
			Digest: "sha256:" + strings.Repeat("3", 64)}},
		DSNSlot: "DATABASE_URL", ClusterName: "iori-000000000000000000000001-pg",
		ClusterUID: "44000000-0000-4000-8000-000000000004", NamespaceUID: "45000000-0000-4000-8000-000000000005",
	}
}

func TestCNPGDatabaseNetworkRestrictsOneRevisionAndPrimary(t *testing.T) {
	intent := networkIntentFixture()
	open, err := intent.policy(true)
	if err != nil {
		t.Fatal(err)
	}
	peer := open.Spec.Ingress[0].From[0]
	source, err := intent.Scope.DatabaseNetworkLabelValue()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(open.Spec.PodSelector.MatchLabels, map[string]string{"cnpg.io/cluster": intent.ClusterName,
		"cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary"}) ||
		!reflect.DeepEqual(open.Spec.PolicyTypes, []string{"Ingress"}) ||
		!reflect.DeepEqual(peer.NamespaceSelector.MatchLabels, map[string]string{"kubernetes.io/metadata.name": intent.Scope.AccountID}) ||
		!reflect.DeepEqual(peer.PodSelector.MatchLabels, map[string]string{
			workloaddelivery.DatabaseNetworkLabel: source, "iori.pro-robotech.io/environment-id": intent.Scope.EnvironmentID}) ||
		!reflect.DeepEqual(open.Spec.Ingress[0].Ports, []cnpgNetworkPort{{Protocol: "TCP", Port: 5432}}) {
		t.Fatal("policy did not select exactly the authorized application revision and CNPG primary")
	}
	changed := intent
	changed.Scope.Revision = "5"
	next, err := changed.policy(true)
	if err != nil || next.Metadata.Name == open.Metadata.Name ||
		reflect.DeepEqual(next.Spec.Ingress[0].From[0].PodSelector, peer.PodSelector) {
		t.Fatal("a replacement revision shared its former network identity")
	}
}

func TestCNPGDatabaseNetworkReopensTransientClosureAndRevokes(t *testing.T) {
	t.Run("readback, close, restore and remove", func(t *testing.T) {
		intent := networkIntentFixture()
		client, fake := newNetworkKubeFixture(t, intent)
		for _, op := range []struct{ open, remove, exists bool }{
			{true, false, true}, {false, false, true}, {true, false, true}, {false, true, false},
		} {
			err := client.apply(t.Context(), intent, op.open, op.remove)
			if err != nil || (fake.object != nil) != op.exists ||
				op.exists && (len(fake.object.Spec.Ingress) != 0) != op.open {
				t.Fatalf("unexpected ingress lifecycle decision %+v: %v", op, err)
			}
		}
		if !reflect.DeepEqual(fake.mutations, []string{"POST", "PUT", "PUT", "DELETE"}) {
			t.Fatalf("unexpected native writes: %v", fake.mutations)
		}
	})
	t.Run("active policy is closed if admission protection is lost", func(t *testing.T) {
		intent := networkIntentFixture()
		client, fake := newNetworkKubeFixture(t, intent)
		if err := client.apply(t.Context(), intent, true, false); err != nil {
			t.Fatal(err)
		}
		fake.expired = true
		if err := client.apply(t.Context(), intent, true, false); err == nil || fake.object == nil || len(fake.object.Spec.Ingress) != 0 {
			t.Fatal("an active policy remained open after a failed protection check")
		}
	})
}

type cnpgNetworkKubeFixture struct {
	mu         sync.Mutex
	t          *testing.T
	name       string
	policy     json.RawMessage
	object     *cnpgNetworkPolicyObject
	additional []json.RawMessage
	mutations  []string
	expired    bool
	write      func(*http.Request)
	guardReady func(context.Context) bool
}

func newNetworkKubeFixture(t *testing.T, intent cnpgIngressIntent) (*cnpgNetworkKubernetes, *cnpgNetworkKubeFixture) {
	t.Helper()
	policy, err := os.ReadFile("../../deploy/iori/files/kind/cnpg-workload-ingress-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := intent.policy(false)
	if err != nil {
		t.Fatal(err)
	}
	uid := intent.targetNamespaceUID()
	f := &cnpgNetworkKubeFixture{t: t, name: expected.Metadata.Name, policy: json.RawMessage(strings.ReplaceAll(string(policy), "@NAMESPACE_UID@", uid))}
	tokenData, err := json.Marshal(map[string]any{"sub": "system:serviceaccount:prt-iori:iori-controller", "kubernetes.io": map[string]any{
		"namespace": "prt-iori", "serviceaccount": map[string]string{"name": "iori-controller", "uid": "46000000-0000-4000-8000-000000000006"},
		"pod": map[string]string{"name": "iori-controller", "uid": "47000000-0000-4000-8000-000000000007"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	token := "e30." + base64.RawURLEncoding.EncodeToString(tokenData) + ".c2ln"
	return &cnpgNetworkKubernetes{origin: "https://api.example.test", namespaceUID: uid, timeout: time.Second,
		credentials: func(context.Context) (string, error) { return token, nil }, client: &http.Client{Transport: f}}, f
}

func (f *cnpgNetworkKubeFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path, method := request.URL.Path, request.Method
	if f.write != nil && method != http.MethodGet {
		f.write(request)
	}
	code, body := http.StatusOK, []byte(`{"apiVersion":"v1","kind":"Status"}`)
	switch {
	case strings.Contains(path, "/validatingadmissionpolicies/"):
		observed := 1
		if f.expired || (f.guardReady != nil && !f.guardReady(request.Context())) {
			observed = 0
		}
		body = fmt.Appendf(nil, `{"apiVersion":%q,"kind":"ValidatingAdmissionPolicy","metadata":{"name":%q,"uid":"48000000-0000-4000-8000-000000000008","resourceVersion":"123","generation":1},"spec":%s,"status":{"observedGeneration":%d,"typeChecking":{}}}`,
			cnpgMaterialGrantGuardVersion, cnpgNetworkGuardName, f.policy, observed)
	case strings.Contains(path, "/validatingadmissionpolicybindings/"):
		body = fmt.Appendf(nil, `{"apiVersion":%q,"kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":%q,"uid":"49000000-0000-4000-8000-000000000009","resourceVersion":"123","generation":1},"spec":{"policyName":%q,"validationActions":["Deny"]}}`,
			cnpgMaterialGrantGuardVersion, cnpgNetworkGuardName, cnpgNetworkGuardName)
	case method == http.MethodPost && path == cnpgNetworkPolicyPath && request.URL.Query().Get("dryRun") == "All":
		code = http.StatusForbidden
		body = fmt.Appendf(nil, `{"apiVersion":"v1","kind":"Status","reason":"Forbidden","code":403,"message":"ValidatingAdmissionPolicy 'iori-cnpg-workload-ingress' with binding 'iori-cnpg-workload-ingress' denied request: Iori CNPG workload ingress denied %s"}`, request.URL.Query().Get("fieldManager"))
	case method == http.MethodPost && path == cnpgNetworkPolicyPath || method == http.MethodPut && path == cnpgNetworkPolicyPath+"/"+f.name:
		var obj cnpgNetworkPolicyObject
		if json.NewDecoder(request.Body).Decode(&obj) != nil {
			f.t.Fatal("malformed native policy write")
		}
		if f.object != nil && (f.object.Metadata.UID != obj.Metadata.UID || f.object.Metadata.ResourceVersion != obj.Metadata.ResourceVersion) {
			f.t.Fatal("replacement lacked revision preconditions")
		}
		obj.Metadata.UID = "50000000-0000-4000-8000-000000000010"
		obj.Metadata.ResourceVersion = fmt.Sprint(124 + len(f.mutations))
		f.object = &obj
		f.mutations = append(f.mutations, method)
	case method == http.MethodGet && path == cnpgNetworkPolicyPath:
		items := append([]json.RawMessage{}, f.additional...)
		if f.object != nil {
			raw, err := json.Marshal(map[string]any{"metadata": f.object.Metadata, "spec": f.object.Spec})
			if err != nil {
				f.t.Fatal(err)
			}
			items = append(items, raw)
		}
		body, _ = json.Marshal(map[string]any{"apiVersion": cnpgNetworkPolicyAPI, "kind": "NetworkPolicyList", "items": items})
	case method == http.MethodGet && path == cnpgNetworkPolicyPath+"/"+f.name:
		if f.object == nil {
			code = http.StatusNotFound
		} else {
			body, _ = json.Marshal(f.object)
		}
	case method == http.MethodDelete && path == cnpgNetworkPolicyPath+"/"+f.name:
		var opts struct {
			Preconditions struct{ UID, ResourceVersion string }
		}
		if json.NewDecoder(request.Body).Decode(&opts) != nil ||
			opts.Preconditions.UID != f.object.Metadata.UID || opts.Preconditions.ResourceVersion != f.object.Metadata.ResourceVersion {
			f.t.Fatal("deletion lacked revision preconditions")
		}
		f.object = nil
		f.mutations = append(f.mutations, method)
	default:
		f.t.Fatalf("unexpected network policy operation %s %s", method, path)
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}, nil
}
