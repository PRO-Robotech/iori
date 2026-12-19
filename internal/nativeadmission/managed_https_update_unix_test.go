//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type httpsUpdateFixture struct {
	*httpsAdmissionFixture
	attempt kubeobserve.ManagedHTTPSUpdateAttempt
	before  map[string]any
	after   map[string]any
}

func newHTTPSUpdateFixture(t *testing.T, kind string) *httpsUpdateFixture {
	t.Helper()
	base := newHTTPSAdmissionFixture(t)
	updated := base.target
	updated.Port = 8081
	plan, err := kubeobserve.PlanManagedHTTPSRoute(base.profile, updated)
	if err != nil {
		t.Fatal(err)
	}
	original, err := kubeobserve.PlanManagedHTTPSRoute(base.profile, base.target)
	if err != nil {
		t.Fatal(err)
	}
	before, after := managedManifest(t, original, kind), managedManifest(t, plan, kind)
	var resource, changed, fixed, createID string
	switch kind {
	case "Service":
		resource, changed, fixed = "services", "f:ports", "f:selector"
		for _, doc := range []map[string]any{before, after} {
			spec := doc["spec"].(map[string]any)
			spec["clusterIP"] = "10.96.10.1"
			spec["clusterIPs"] = []string{"10.96.10.1"}
			spec["ipFamilies"] = []string{"IPv4"}
			spec["ipFamilyPolicy"] = "SingleStack"
			spec["internalTrafficPolicy"] = "Cluster"
			spec["sessionAffinity"] = "None"
			doc["status"] = map[string]any{"loadBalancer": map[string]any{}}
		}
	case "NetworkPolicy":
		resource, changed, fixed = "networkpolicies", "f:ingress", "f:podSelector"
	case "HTTPRoute":
		resource, changed, fixed = "httproutes", "f:rules", "f:parentRefs"
		createID = httpsAuditID
	}
	version := before["apiVersion"].(string)
	for _, doc := range []map[string]any{before, after} {
		meta := doc["metadata"].(map[string]any)
		meta["uid"], meta["resourceVersion"], meta["creationTimestamp"] = httpsObjectUID, "42", "2026-12-18T01:00:00Z"
	}
	if kind != "Service" {
		before["metadata"].(map[string]any)["generation"] = 1
		after["metadata"].(map[string]any)["generation"] = 2
	}
	fields := func(manager string, owns map[string]any) map[string]any {
		return map[string]any{"manager": manager, "operation": "Update", "apiVersion": version,
			"time": "2026-12-18T01:00:02Z", "fieldsType": "FieldsV1", "fieldsV1": map[string]any{"f:spec": owns}}
	}
	beforeFields, afterFields, previousFields := map[string]any{}, map[string]any{}, map[string]any{fixed: map[string]any{}}
	if kind == "Service" {
		portFields := map[string]any{".": map[string]any{}, "f:name": map[string]any{}, "f:port": map[string]any{},
			"f:protocol": map[string]any{}, "f:targetPort": map[string]any{}}
		beforeFields = map[string]any{".": map[string]any{}, `k:{"port":8080,"protocol":"TCP"}`: portFields}
		afterFields = map[string]any{`k:{"port":8081,"protocol":"TCP"}`: portFields}
		previousFields[changed] = map[string]any{}
	}
	before["metadata"].(map[string]any)["managedFields"] = []any{
		fields("Go-http-client", map[string]any{fixed: map[string]any{}, changed: beforeFields}),
	}
	after["metadata"].(map[string]any)["managedFields"] = []any{
		fields("Go-http-client", previousFields),
		fields(kubeobserve.ManagedHTTPSUpdateFieldManager, map[string]any{changed: afterFields}),
	}
	canonical, err := jcs.Transform(marshalHTTPSAdmissionTest(t, before))
	if err != nil {
		t.Fatal(err)
	}
	a := kubeobserve.ManagedHTTPSUpdateAttempt{
		InstallationID: base.profile.InstallationID, ClusterID: base.profile.ClusterID, ComponentID: base.target.ComponentID,
		Address: base.target.Address, NamespaceUID: base.target.Deployment.NamespaceUID, DeploymentUID: base.target.Deployment.UID,
		ServiceAccountUID: base.target.ServiceAccountUID,
		Kind:              kind, Resource: resource, APIVersion: version, UID: httpsObjectUID, Name: before["metadata"].(map[string]any)["name"].(string),
		ResourceVersion: "42", OldObjectSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)),
		HTTPRouteCreateID: createID,
		Revision:          base.attempt.Revision, BeforePort: base.target.Port, AfterPort: updated.Port, DispatchBefore: base.attempt.DispatchBefore,
	}
	base.config.ResolveAuthorizedUpdate = func(_ context.Context, got kubeobserve.ManagedHTTPSUpdateAttempt) (*kubeobserve.ManagedHTTPSRoute, error) {
		if got != a {
			return nil, errors.New("revision superseded")
		}
		return plan, nil
	}
	group, api, grouped := strings.Cut(version, "/")
	if !grouped {
		group, api = "", version
	}
	base.request.Operation, base.request.Name = "UPDATE", a.Name
	base.request.Kind = groupVersionKind{Group: group, Version: api, Kind: kind}
	base.request.Resource = groupVersionResource{Group: group, Version: api, Resource: resource}
	base.request.Options = nativeAdmissionOptions{APIVersion: "meta.k8s.io/v1", Kind: "UpdateOptions",
		FieldManager: kubeobserve.ManagedHTTPSUpdateFieldManager, FieldValidation: "Strict"}
	return &httpsUpdateFixture{base, a, before, after}
}

func managedManifest(t *testing.T, plan *kubeobserve.ManagedHTTPSRoute, kind string) map[string]any {
	t.Helper()
	if kind == "HTTPRoute" {
		raw, err := plan.HTTPRouteCreateManifest(httpsAuditID)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	raws, err := plan.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["kind"] == kind {
			return doc
		}
	}
	t.Fatalf("missing %s manifest", kind)
	return nil
}

func (f *httpsUpdateFixture) begin(t *testing.T, h *ManagedHTTPSAdmission) func() {
	t.Helper()
	if _, err := h.WriterCredentials(f.ctx); err != nil {
		t.Fatal(err)
	}
	finish, err := h.BeginUpdate(f.ctx, f.attempt)
	if err != nil {
		t.Fatal(err)
	}
	return finish
}

func (f *httpsUpdateFixture) serve(t *testing.T, h *ManagedHTTPSAdmission) response {
	t.Helper()
	f.request.OldObject = marshalHTTPSAdmissionTest(t, f.before)
	f.request.Object = marshalHTTPSAdmissionTest(t, f.after)
	return f.httpsAdmissionFixture.serve(t, h)
}

func TestManagedHTTPSUpdateAllowsOneExactCurrentPortChange(t *testing.T) {
	for _, kind := range []string{"Service", "NetworkPolicy", "HTTPRoute"} {
		t.Run(kind, func(t *testing.T) {
			f := newHTTPSUpdateFixture(t, kind)
			h := f.open(t)
			if f.serve(t, h).Allowed {
				t.Fatal("allowed an unarmed update")
			}
			defer f.begin(t, h)()
			if decision := f.serve(t, h); !decision.Allowed {
				t.Fatalf("denied current prepared port change: %+v", decision.Status)
			}
			if f.serve(t, h).Allowed {
				t.Fatal("allowed a second use of the preparation")
			}
		})
	}
}

func TestManagedHTTPSUpdateRejectsReplacingTheRouteBinding(t *testing.T) {
	f := newHTTPSUpdateFixture(t, "HTTPRoute")
	h := f.open(t)
	defer f.begin(t, h)()
	annotations := f.after["metadata"].(map[string]any)["annotations"].(map[string]any)
	annotations["gateway.envoyproxy.io/iori-observability-binding"] = strings.Repeat("b", 64)
	if f.serve(t, h).Allowed {
		t.Fatal("allowed changing the reserved route binding during a port-only update")
	}
}

func TestManagedHTTPSUpdateRejectsActorScopeAndUnpreparedEffects(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*httpsUpdateFixture)
	}{
		{"other writer token", func(f *httpsUpdateFixture) { f.request.User.Extra[kubeCredentialID] = []string{"JTI=" + httpsOtherUID} }},
		{"other writer pod", func(f *httpsUpdateFixture) { f.request.User.Extra[kubePodUID] = []string{httpsOtherUID} }},
		{"other writer service account", func(f *httpsUpdateFixture) { f.request.User.UID = httpsOtherUID }},
		{"another namespace", func(f *httpsUpdateFixture) { f.request.Namespace = "acc00000000000000000" }},
		{"status subresource", func(f *httpsUpdateFixture) { f.request.SubResource = "status" }},
		{"dry run", func(f *httpsUpdateFixture) { f.request.DryRun = true }},
		{"wrong field manager", func(f *httpsUpdateFixture) { f.request.Options.FieldManager = "foreign" }},
		{"stale assignment", func(f *httpsUpdateFixture) { f.attempt.Revision.Revision++ }},
		{"replaced workload", func(f *httpsUpdateFixture) {
			f.config.CheckWorkload = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
				return kubeobserve.ErrManagedHTTPSMismatch
			}
		}},
		{"new UID", func(f *httpsUpdateFixture) { f.after["metadata"].(map[string]any)["uid"] = httpsOtherUID }},
		{"old resourceVersion", func(f *httpsUpdateFixture) { f.before["metadata"].(map[string]any)["resourceVersion"] = "43" }},
		{"owner reference", func(f *httpsUpdateFixture) { delete(f.after["metadata"].(map[string]any), "ownerReferences") }},
		{"service allocation", func(f *httpsUpdateFixture) { f.after["spec"].(map[string]any)["clusterIP"] = "10.96.10.2" }},
		{"wrong port", func(f *httpsUpdateFixture) {
			f.after["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any)["targetPort"] = 8082
		}},
		{"selector", func(f *httpsUpdateFixture) { delete(f.after["spec"].(map[string]any), "selector") }},
		{"owner of an unrelated port", func(f *httpsUpdateFixture) {
			rows := f.after["metadata"].(map[string]any)["managedFields"].([]any)
			spec := rows[1].(map[string]any)["fieldsV1"].(map[string]any)["f:spec"].(map[string]any)
			spec["f:ports"].(map[string]any)[`k:{"port":8082,"protocol":"TCP"}`] = map[string]any{}
		}},
		{"ownership outside the port list", func(f *httpsUpdateFixture) {
			rows := f.after["metadata"].(map[string]any)["managedFields"].([]any)
			rows[1].(map[string]any)["fieldsV1"].(map[string]any)["f:metadata"] = map[string]any{}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newHTTPSUpdateFixture(t, "Service")
			test.edit(f)
			h := f.open(t)
			defer f.begin(t, h)()
			if f.serve(t, h).Allowed {
				t.Fatal("allowed an update outside the prepared effect")
			}
		})
	}
}
