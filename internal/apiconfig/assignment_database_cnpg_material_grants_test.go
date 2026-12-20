// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	materialTestNamespaceUID = "11111111-1111-4111-8111-111111111111"
	materialTestActorUID     = "22222222-2222-4222-8222-222222222222"
	materialTestPodUID       = "33333333-3333-4333-8333-333333333333"
)

func TestCNPGMaterialNamedGrantsAndRevocation(t *testing.T) {
	f := newCNPGGrantFixture(t)
	order, ns := materialGrantTestOrder("preview")
	err := f.manager.withOrder(t.Context(), order, ns, cnpgMaterialBindingGrant, func(context.Context) error {
		if len(f.objects) != 2 {
			t.Fatal("transient RBAC was not established")
		}
		actual, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range f.objects {
			if object.Kind == "Role" {
				if len(object.Rules) != 4 || !reflect.DeepEqual(object.Rules[3].Names, []string{actual.RuntimeRoleName + "-password"}) {
					t.Fatalf("unexpected material Role: %+v", object.Rules)
				}
			} else if len(object.Subjects) != 1 || object.Subjects[0].Name != cnpgMaterialGrantSA {
				t.Fatalf("unexpected RoleBinding: %+v", object.Subjects)
			}
		}
		return nil
	})
	if err != nil || len(f.objects) != 0 || !strings.Contains(strings.Join(f.operations, ","), "create Role,create RoleBinding,delete RoleBinding,delete Role") {
		t.Fatalf("grant was not revoked in order: %v %v", f.operations, err)
	}
	other, otherNS := materialGrantTestOrder("production")
	a, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	if err != nil {
		t.Fatal(err)
	}
	b, err := dbordereffect.CNPGMaterialTargetForOrder(otherNS, other)
	if err != nil || a == b || otherNS.NamespaceUID != ns.NamespaceUID {
		t.Fatal("shared namespace did not produce independently named Environment resources")
	}
	err = f.manager.withOrder(t.Context(), other, otherNS, cnpgMaterialTLSGrant, func(context.Context) error {
		for _, object := range f.objects {
			if object.Kind == "Role" && (len(object.Rules) != 1 || !reflect.DeepEqual(object.Rules[0].Names, []string{b.ClusterName + "-server-tls"})) {
				t.Fatalf("TLS metadata grant includes foreign access: %+v", object.Rules)
			}
		}
		return nil
	})
	if err != nil || len(f.objects) != 0 {
		t.Fatalf("TLS metadata grant did not drain: %v", err)
	}
}

func TestCNPGMaterialGrantClosesAfterCanceledRead(t *testing.T) {
	f := newCNPGGrantFixture(t)
	order, ns := materialGrantTestOrder("preview")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := f.manager.withOrder(ctx, order, ns, cnpgMaterialBindingGrant, func(context.Context) error {
		cancel()
		return context.Canceled
	}); !errors.Is(err, context.Canceled) || len(f.objects) != 0 {
		t.Fatalf("cleanup was canceled with the read: %v %v", f.operations, err)
	}
}

func TestCNPGMaterialGrantRefusesMissingGuardAndForeignOwner(t *testing.T) {
	for _, fault := range []string{"wrong canary nonce", "unchecked policy", "foreign binding", "narrowed object selector", "narrowed namespace selector"} {
		t.Run(fault, func(t *testing.T) {
			f := newCNPGGrantFixture(t)
			f.fault = fault
			if strings.HasPrefix(fault, "narrowed ") {
				var policy map[string]any
				if err := json.Unmarshal(f.policy, &policy); err != nil {
					t.Fatal(err)
				}
				selector := "objectSelector"
				if fault == "narrowed namespace selector" {
					selector = "namespaceSelector"
				}
				policy["matchConstraints"].(map[string]any)[selector] = map[string]any{"matchLabels": map[string]string{"unsupported": "true"}}
				var err error
				f.policy, err = json.Marshal(policy)
				if err != nil {
					t.Fatal(err)
				}
			}
			order, ns := materialGrantTestOrder("preview")
			if fault == "foreign binding" {
				target, _ := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
				foreignOwner := cnpgMaterialGrantOwner{APIVersion: "v1", Kind: "Pod", Name: "foreign", UID: "99999999-9999-4999-8999-999999999999"}
				_, binding, err := cnpgMaterialGrantObjects(ns.Namespace, cnpgMaterialTLSGrant, target, foreignOwner)
				if err != nil {
					t.Fatal(err)
				}
				binding.Metadata.UID, binding.Metadata.ResourceVersion = materialTestPodUID, "721"
				f.objects[cnpgMaterialGrantCollection("rolebindings", ns.Namespace)+"/"+binding.Metadata.Name] = binding
			}
			err := f.manager.withOrder(t.Context(), order, ns, cnpgMaterialTLSGrant, func(context.Context) error {
				t.Fatal("unsafe native state reached the protected read")
				return nil
			})
			if err == nil || len(f.operations) != 0 {
				t.Fatalf("unsafe grant mutated Kubernetes: %v %v", f.operations, err)
			}
		})
	}
}

type cnpgGrantFixture struct {
	test       *testing.T
	manager    *cnpgMaterialGrants
	objects    map[string]cnpgMaterialGrantObject
	operations []string
	policy     json.RawMessage
	fault      string
}

func newCNPGGrantFixture(t *testing.T) *cnpgGrantFixture {
	t.Helper()
	policy, err := os.ReadFile("../../deploy/iori/files/kind/cnpg-material-grants-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var livePolicy map[string]any
	if err := json.Unmarshal(policy, &livePolicy); err != nil {
		t.Fatal(err)
	}
	// These selectors are returned as explicit empty objects by the API.
	constraints := livePolicy["matchConstraints"].(map[string]any)
	for _, selector := range []string{"objectSelector", "namespaceSelector"} {
		if _, present := constraints[selector]; !present {
			constraints[selector] = map[string]any{}
		}
	}
	policy, err = json.Marshal(livePolicy)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := json.Marshal(map[string]any{
		"sub": dbordereffect.CNPGQualificationActorUsername,
		"kubernetes.io": map[string]any{
			"namespace":      "prt-cnpg",
			"serviceaccount": map[string]string{"name": cnpgMaterialGrantSA, "uid": materialTestActorUID},
			"pod":            map[string]string{"name": "capture", "uid": materialTestPodUID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := "e30." + base64.RawURLEncoding.EncodeToString(projected) + ".c2ln"
	f := &cnpgGrantFixture{test: t, objects: make(map[string]cnpgMaterialGrantObject),
		policy: json.RawMessage(strings.NewReplacer("@NAMESPACE_UID@", materialTestNamespaceUID, "@CAPTURE_UID@", materialTestActorUID).Replace(string(policy)))}
	f.manager = &cnpgMaterialGrants{origin: "https://api.example.test", credentials: func(context.Context) (string, error) { return token, nil },
		reader:       dbordereffect.WriterIdentity{Username: dbordereffect.CNPGQualificationActorUsername, UID: materialTestActorUID},
		namespaceUID: materialTestNamespaceUID, client: &http.Client{Transport: f}}
	for i := range f.manager.slots {
		f.manager.slots[i] = make(chan struct{}, 1)
	}
	return f
}

func materialGrantTestOrder(environment string) (dborderowner.EffectOrder, dbordereffect.NamespaceTarget) {
	scope := dborderowner.Scope{InstallationID: "iori-kind", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "orders", EnvironmentID: environment}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "application"},
		AttemptID: "44444444-4444-4444-8444-444444444444", DecisionID: "55555555-5555-4555-8555-555555555555"}
	return order, dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "kind", Namespace: "prt-cnpg", NamespaceUID: materialTestNamespaceUID}
}

func (f *cnpgGrantFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	const status = `{"apiVersion":"v1","kind":"Status"}`
	code, data := http.StatusOK, []byte(status)
	path := request.URL.Path
	switch {
	case strings.HasSuffix(path, "/selfsubjectreviews") && request.Method == "POST":
		code = http.StatusCreated
		data = fmt.Appendf(nil, `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{"userInfo":{"username":%q,"uid":%q,"extra":{"authentication.kubernetes.io/pod-name":["capture"],"authentication.kubernetes.io/pod-uid":[%q]}}}}`,
			dbordereffect.CNPGQualificationActorUsername, materialTestActorUID, materialTestPodUID)
	case strings.HasSuffix(path, "/selfsubjectaccessreviews") && request.Method == "POST":
		code = http.StatusCreated
		var query struct {
			Spec struct {
				ResourceAttributes struct{ Name, Group, Resource, Verb, Namespace string }
			}
		}
		if err := json.NewDecoder(request.Body).Decode(&query); err != nil {
			f.test.Fatal(err)
		}
		attrs := query.Spec.ResourceAttributes
		allowed := false
		for key, binding := range f.objects {
			if binding.Kind != "RoleBinding" {
				continue
			}
			role := f.objects[strings.Replace(key, "/rolebindings/", "/roles/", 1)]
			for _, rule := range role.Rules {
				if attrs.Namespace == "prt-cnpg" && attrs.Verb == "get" &&
					attrs.Name == rule.Names[0] && attrs.Resource == rule.Resources[0] && attrs.Group == rule.Groups[0] {
					allowed = true
				}
			}
		}
		data = fmt.Appendf(nil, `{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":%t}}`, allowed)
	case strings.Contains(path, "/validatingadmissionpolicies/"):
		observed := 1
		if f.fault == "unchecked policy" {
			observed = 0
		}
		data = fmt.Appendf(nil, `{"apiVersion":%q,"kind":"ValidatingAdmissionPolicy","metadata":{"name":%q,"generation":1,"uid":"66666666-6666-4666-8666-666666666666","resourceVersion":"10"},"spec":%s,"status":{"observedGeneration":%d,"typeChecking":{}}}`,
			cnpgMaterialGrantGuardVersion, cnpgMaterialGrantGuardName, f.policy, observed)
	case strings.Contains(path, "/validatingadmissionpolicybindings/"):
		data = fmt.Appendf(nil, `{"apiVersion":%q,"kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":%q,"generation":1,"uid":"77777777-7777-4777-8777-777777777777","resourceVersion":"11"},"spec":{"policyName":%q,"validationActions":["Deny"]}}`,
			cnpgMaterialGrantGuardVersion, cnpgMaterialGrantGuardName, cnpgMaterialGrantGuardName)
	case request.Method == "POST" && request.URL.Query().Get("dryRun") == "All":
		code = http.StatusForbidden
		name := request.URL.Query().Get("fieldManager")
		if f.fault == "wrong canary nonce" {
			name = "foreign"
		}
		data = fmt.Appendf(nil, `{"apiVersion":"v1","kind":"Status","code":403,"reason":"Forbidden","message":"ValidatingAdmissionPolicy 'iori-cnpg-material-grants' denied request: Iori CNPG material grant denied %s"}`, name)
	case request.Method == "POST":
		code = http.StatusCreated
		var grant cnpgMaterialGrantObject
		if err := json.NewDecoder(request.Body).Decode(&grant); err != nil {
			f.test.Fatal(err)
		}
		grant.Metadata.UID, grant.Metadata.ResourceVersion = "88888888-8888-4888-8888-888888888888", "732"
		f.objects[path+"/"+grant.Metadata.Name] = grant
		f.operations = append(f.operations, "create "+grant.Kind)
	case request.Method == "DELETE":
		object := f.objects[path]
		var options struct {
			Preconditions struct{ UID, ResourceVersion string }
		}
		if err := json.NewDecoder(request.Body).Decode(&options); err != nil ||
			options.Preconditions.UID != object.Metadata.UID || options.Preconditions.ResourceVersion != object.Metadata.ResourceVersion {
			f.test.Fatal("unsafe DELETE did not select the same UID and revision")
		}
		delete(f.objects, path)
		f.operations = append(f.operations, "delete "+object.Kind)
	case request.Method == "GET" && strings.HasPrefix(path, "/apis/"+cnpgMaterialGrantAPIVersion+"/"):
		if grant, exists := f.objects[path]; exists {
			data, _ = json.Marshal(grant)
		} else {
			code = http.StatusNotFound
		}
	default:
		f.test.Fatalf("unexpected Kubernetes request %s %s", request.Method, path)
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
}
