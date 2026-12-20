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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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
	f.start()
	err := f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialBindingGrant}, func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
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
	if objects, operations := f.snapshot(); err != nil || objects != 0 || !strings.Contains(operations, "create Role,create RoleBinding,delete RoleBinding,delete Role") {
		t.Fatalf("grant was not revoked in order: %v %v", operations, err)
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
	err = f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: other, namespace: otherNS, purpose: cnpgMaterialTLSGrant}, func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, object := range f.objects {
			if object.Kind == "Role" && (len(object.Rules) != 1 || !reflect.DeepEqual(object.Rules[0].Names, []string{b.ClusterName + "-server-tls"})) {
				t.Fatalf("TLS metadata grant includes foreign access: %+v", object.Rules)
			}
		}
		return nil
	})
	if objects, _ := f.snapshot(); err != nil || objects != 0 {
		t.Fatalf("TLS metadata grant did not drain: %v", err)
	}
}

func TestCNPGMaterialGrantClosesAfterCanceledRead(t *testing.T) {
	f := newCNPGGrantFixture(t)
	order, ns := materialGrantTestOrder("preview")
	f.start()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := f.manager.readWithGrant(ctx, cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialBindingGrant}, func(context.Context) error {
		cancel()
		return context.Canceled
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("the canceled read succeeded: %v", err)
	}
	f.awaitObjects(0)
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
				f.seed(order, ns, foreignMaterialGrantOwner(), time.Now().Add(4*time.Second), true)
			}
			f.start()
			err := f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialTLSGrant}, func(context.Context) error {
				t.Fatal("unsafe native state reached the protected read")
				return nil
			})
			if _, operations := f.snapshot(); err == nil || operations != "" {
				t.Fatalf("unsafe grant mutated Kubernetes: %v %v", operations, err)
			}

		})
	}
}

func TestCNPGMaterialStartupReapsOrphansAndPreservesAnotherPod(t *testing.T) {
	f := newCNPGGrantFixture(t)
	order, ns := materialGrantTestOrder("preview")
	other, otherNS := materialGrantTestOrder("production")
	target, _ := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	foreign, _ := dbordereffect.CNPGMaterialTargetForOrder(otherNS, other)
	if target.ClusterName[5] == foreign.ClusterName[5] {
		t.Fatal("fixture must exercise distinct controller slots")
	}
	own := cnpgMaterialGrantOwner{APIVersion: "v1", Kind: "Pod", Name: "capture", UID: materialTestPodUID}
	f.seed(order, ns, own, time.Now().Add(3*time.Second), true)
	f.seed(other, otherNS, foreignMaterialGrantOwner(), time.Now().Add(1500*time.Millisecond), true)
	f.start()
	f.awaitObjects(2)
	if _, operations := f.snapshot(); operations != "delete RoleBinding,delete Role" {
		t.Fatalf("startup touched live foreign RBAC: %s", operations)
	}
	// The next reconciliation pass reaps the expired former Pod's grant
	// even though it never received a read request for either environment.
	f.awaitObjects(0)
}

func TestCNPGMaterialTwoControllersNeverAdoptAnotherPodsLease(t *testing.T) {
	f := newCNPGGrantFixture(t)
	other := &cnpgMaterialGrants{origin: f.manager.origin, client: f.manager.client,
		credentials:  projectedMaterialToken(t, foreignMaterialGrantOwner().Name, foreignMaterialGrantOwner().UID),
		namespaceUID: f.manager.namespaceUID, confirm: f.manager.confirm}
	for i := range other.slots {
		other.slots[i] = make(chan *cnpgMaterialGrantAttempt)
	}
	f.start()
	f.startManager(other)
	order, ns := materialGrantTestOrder("preview")
	intent := cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialTLSGrant}
	reading := make(chan struct{})
	finish := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- f.manager.readWithGrant(t.Context(), intent, func(ctx context.Context) error {
			close(reading)
			select {
			case <-finish:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-reading:
	case err := <-result:
		t.Fatalf("first Pod never opened its own lease: %v", err)
	}
	if err := other.readWithGrant(t.Context(), intent, func(context.Context) error {
		t.Fatal("second Pod accepted a foreign live lease")
		return nil
	}); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unexpected conflict result: %v", err)
	}
	if count, operations := f.snapshot(); count != 2 || operations != "create Role,create RoleBinding" {
		t.Fatalf("second Pod altered another Pod's live grant: %s", operations)
	}
	close(finish)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := other.readWithGrant(t.Context(), intent, func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, object := range f.objects {
			if object.Metadata.OwnerReferences[0] != foreignMaterialGrantOwner() {
				t.Fatalf("unexpected lease owner: %+v", object.Metadata.OwnerReferences)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("second Pod was unable to establish its own fresh grant: %v", err)
	}
	f.awaitObjects(0)
}

func TestCNPGMaterialGrantRequiresIndependentCurrentOrder(t *testing.T) {
	f := newCNPGGrantFixture(t)
	f.manager.confirm = func(context.Context, cnpgMaterialGrantIntent, dbordereffect.WriterIdentity) (time.Time, error) {
		return time.Time{}, dborderowner.ErrDenied
	}
	f.start()
	order, ns := materialGrantTestOrder("preview")
	err := f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialTLSGrant}, func(context.Context) error {
		t.Fatal("denied order was allowed to use a Secret")
		return nil
	})
	if objects, operations := f.snapshot(); !errors.Is(err, dborderowner.ErrDenied) || objects != 0 || operations != "" {
		t.Fatalf("denied authority altered Kubernetes: %v %s", err, operations)
	}
}

func TestCNPGMaterialGrantRevokesOnIndependentDriftDuringRead(t *testing.T) {
	f := newCNPGGrantFixture(t)
	verify := f.manager.confirm
	var denied atomic.Bool
	f.manager.confirm = func(ctx context.Context, intent cnpgMaterialGrantIntent, actor dbordereffect.WriterIdentity) (time.Time, error) {
		if denied.Load() {
			return time.Time{}, dborderowner.ErrDenied
		}
		return verify(ctx, intent, actor)
	}
	f.start()
	order, ns := materialGrantTestOrder("preview")
	err := f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialTLSGrant}, func(ctx context.Context) error {
		denied.Store(true)
		<-ctx.Done()
		return nil
	})
	if objects, operations := f.snapshot(); !errors.Is(err, dborderowner.ErrDenied) || objects != 0 {
		t.Fatalf("withdrawn grant was not closed: %v %s", err, operations)
	}
}

func TestCNPGMaterialLostApplyResponseUsesExactReadback(t *testing.T) {
	f := newCNPGGrantFixture(t)
	f.fault = "lost apply response"
	f.start()
	order, ns := materialGrantTestOrder("preview")
	called := false
	err := f.manager.readWithGrant(t.Context(), cnpgMaterialGrantIntent{order: order, namespace: ns, purpose: cnpgMaterialBindingGrant}, func(context.Context) error {
		called = true
		return nil
	})
	if objects, operations := f.snapshot(); err != nil || !called || objects != 0 ||
		operations != "create Role,create RoleBinding,delete RoleBinding,delete Role" {
		t.Fatalf("ambiguous apply was not confirmed and drained: %v %s", err, operations)
	}
}

func foreignMaterialGrantOwner() cnpgMaterialGrantOwner {
	return cnpgMaterialGrantOwner{APIVersion: "v1", Kind: "Pod", Name: "another-capture", UID: "99999999-9999-4999-8999-999999999999"}
}

type cnpgGrantFixture struct {
	test       *testing.T
	mu         sync.Mutex
	created    map[string]time.Time
	revision   uint64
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
	f := &cnpgGrantFixture{test: t, objects: make(map[string]cnpgMaterialGrantObject), created: make(map[string]time.Time),
		policy: json.RawMessage(strings.NewReplacer("@NAMESPACE_UID@", materialTestNamespaceUID, "@CAPTURE_UID@", materialTestActorUID).Replace(string(policy)))}
	f.manager = &cnpgMaterialGrants{origin: "https://api.example.test", credentials: projectedMaterialToken(t, "capture", materialTestPodUID),
		namespaceUID: materialTestNamespaceUID, client: &http.Client{Transport: f},
		confirm: func(_ context.Context, intent cnpgMaterialGrantIntent, actor dbordereffect.WriterIdentity) (time.Time, error) {
			if actor.UID != materialTestActorUID || intent.order.Key.Scope != intent.namespace.Scope {
				return time.Time{}, dborderowner.ErrDenied
			}
			return time.Now().Add(time.Minute), nil
		}}
	for i := range f.manager.slots {
		f.manager.slots[i] = make(chan *cnpgMaterialGrantAttempt)
	}
	return f
}

func projectedMaterialToken(t *testing.T, pod, uid string) func(context.Context) (string, error) {
	t.Helper()
	projected, err := json.Marshal(map[string]any{
		"sub": dbordereffect.CNPGQualificationActorUsername,
		"kubernetes.io": map[string]any{
			"namespace":      "prt-cnpg",
			"serviceaccount": map[string]string{"name": cnpgMaterialGrantSA, "uid": materialTestActorUID},
			"pod":            map[string]string{"name": pod, "uid": uid},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := "e30." + base64.RawURLEncoding.EncodeToString(projected) + ".c2ln"
	return func(context.Context) (string, error) { return token, nil }
}

func (f *cnpgGrantFixture) start() {
	f.startManager(f.manager)
}

func (f *cnpgGrantFixture) startManager(manager *cnpgMaterialGrants) {
	ctx, cancel := context.WithCancel(f.test.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = manager.run(ctx)
	}()
	f.test.Cleanup(func() { cancel(); <-done })
}

func (f *cnpgGrantFixture) snapshot() (int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objects), strings.Join(f.operations, ",")
}

func (f *cnpgGrantFixture) awaitObjects(want int) {
	f.test.Helper()
	ctx, cancel := context.WithTimeout(f.test.Context(), 4*time.Second)
	defer cancel()
	for {
		count, operations := f.snapshot()
		if count == want {
			return
		}
		select {
		case <-ctx.Done():
			f.test.Fatalf("found %d grant objects, wanted %d (%s)", count, want, operations)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (f *cnpgGrantFixture) seed(order dborderowner.EffectOrder, ns dbordereffect.NamespaceTarget, owner cnpgMaterialGrantOwner, expires time.Time, pair bool) {
	f.test.Helper()
	target, err := dbordereffect.CNPGMaterialTargetForOrder(ns, order)
	if err != nil {
		f.test.Fatal(err)
	}
	role, binding, err := cnpgMaterialGrantObjects(cnpgMaterialTLSGrant, target.ClusterName, owner,
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", expires)
	if err != nil {
		f.test.Fatal(err)
	}
	f.save(cnpgMaterialGrantCollection("roles", ns.Namespace)+"/"+role.Metadata.Name, role)
	if pair {
		f.save(cnpgMaterialGrantCollection("rolebindings", ns.Namespace)+"/"+binding.Metadata.Name, binding)
	}
}

func (f *cnpgGrantFixture) save(path string, grant cnpgMaterialGrantObject) {
	f.revision++
	grant.Metadata.UID = fmt.Sprintf("88888888-8888-4888-8888-%012x", f.revision)
	grant.Metadata.ResourceVersion = fmt.Sprint(f.revision)
	f.objects[path] = grant
	f.created[path] = time.Now().UTC().Truncate(time.Second)
}

func materialGrantTestOrder(environment string) (dborderowner.EffectOrder, dbordereffect.NamespaceTarget) {
	scope := dborderowner.Scope{InstallationID: "iori-kind", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "orders", EnvironmentID: environment}}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "application"},
		AttemptID: "44444444-4444-4444-8444-444444444444", DecisionID: "55555555-5555-4555-8555-555555555555"}
	return order, dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "kind", Namespace: "prt-cnpg", NamespaceUID: materialTestNamespaceUID}
}

func (f *cnpgGrantFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const status = `{"apiVersion":"v1","kind":"Status"}`
	code, data := http.StatusOK, []byte(status)
	path := request.URL.Path
	switch {
	case strings.HasSuffix(path, "/selfsubjectreviews") && request.Method == "POST":
		code = http.StatusCreated
		actor, err := kubeobserve.ManagedHTTPSProjectedWriter(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		if err != nil {
			return nil, err
		}
		data = fmt.Appendf(nil, `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview","status":{"userInfo":{"username":%q,"uid":%q,"extra":{"authentication.kubernetes.io/pod-name":[%q],"authentication.kubernetes.io/pod-uid":[%q]}}}}`,
			actor.Username, actor.UID, actor.PodName, actor.PodUID)
	case strings.HasSuffix(path, "/selfsubjectaccessreviews") && request.Method == "POST":
		code = http.StatusCreated
		var query struct {
			Spec struct {
				ResourceAttributes struct{ Name, Group, Resource, Verb, Namespace string }
			}
		}
		if err := json.NewDecoder(request.Body).Decode(&query); err != nil {
			return nil, err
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
	case request.Method == "PATCH" && request.URL.Query().Get("dryRun") == "All":
		code = http.StatusForbidden
		name := request.URL.Query().Get("fieldManager")
		if f.fault == "wrong canary nonce" {
			name = "foreign"
		}
		data = fmt.Appendf(nil, `{"apiVersion":"v1","kind":"Status","code":403,"reason":"Forbidden","message":"ValidatingAdmissionPolicy 'iori-cnpg-material-grants' denied request: Iori CNPG material grant denied %s"}`, name)
	case request.Method == "PATCH":
		code = http.StatusCreated
		var grant cnpgMaterialGrantObject
		if err := json.NewDecoder(request.Body).Decode(&grant); err != nil {
			return nil, err
		}
		if !strings.HasSuffix(path, "/"+grant.Metadata.Name) || request.Header.Get("Content-Type") != "application/apply-patch+yaml" {
			return nil, errors.New("grant missing named apply envelope")
		}
		if _, exists := f.objects[path]; exists {
			code = http.StatusConflict
			break
		}
		f.save(path, grant)
		f.operations = append(f.operations, "create "+grant.Kind)
		if f.fault == "lost apply response" {
			return nil, errors.New("lost response after successful apply")
		}
	case request.Method == "DELETE":
		object := f.objects[path]
		var options struct {
			Preconditions struct{ UID, ResourceVersion string }
		}
		if err := json.NewDecoder(request.Body).Decode(&options); err != nil ||
			options.Preconditions.UID != object.Metadata.UID || options.Preconditions.ResourceVersion != object.Metadata.ResourceVersion {
			return nil, errors.New("unsafe DELETE did not select the same UID and revision")
		}
		delete(f.objects, path)
		delete(f.created, path)
		f.operations = append(f.operations, "delete "+object.Kind)
	case request.Method == "GET" && strings.HasPrefix(path, "/apis/"+cnpgMaterialGrantAPIVersion+"/"):
		if grant, exists := f.objects[path]; exists {
			raw, _ := json.Marshal(grant)
			var object map[string]any
			if err := json.Unmarshal(raw, &object); err != nil {
				return nil, err
			}
			object["metadata"].(map[string]any)["creationTimestamp"] = f.created[path]
			data, _ = json.Marshal(object)
		} else {
			code = http.StatusNotFound
		}
	default:
		return nil, fmt.Errorf("unexpected Kubernetes request %s %s", request.Method, path)
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
}
