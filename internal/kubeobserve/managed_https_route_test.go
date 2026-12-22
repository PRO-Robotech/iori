// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestManagedHTTPSRouteIssuerPinsOpenBaoNamespaceAndServiceAccount(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	route, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	issuer := route.IssuerPlan()
	for _, tt := range []struct {
		name string
		edit func(vault, auth, kubernetes map[string]any)
	}{
		{"unscoped OpenBao", func(vault, _, _ map[string]any) { delete(vault, "namespace") }},
		{"foreign OpenBao tenant", func(vault, _, _ map[string]any) { vault["namespace"] = "another-tenant" }},
		{"static Vault token", func(_, auth, _ map[string]any) { auth["tokenSecretRef"] = map[string]string{"name": "wrong"} }},
		{"foreign Vault role", func(_, _, kube map[string]any) { kube["role"] = "another-route" }},
		{"foreign ServiceAccount", func(_, _, kube map[string]any) { kube["serviceAccountRef"] = map[string]string{"name": issuer.Name} }},
		{"additional JWT audience", func(_, _, kube map[string]any) {
			kube["serviceAccountRef"] = map[string]any{"name": issuer.ServiceAccount, "audiences": []string{"other-audience"}}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			kube := map[string]any{
				"mountPath": ManagedHTTPSVaultAuthMount, "role": issuer.Name,
				"serviceAccountRef": map[string]string{"name": issuer.ServiceAccount},
			}
			auth := map[string]any{"kubernetes": kube}
			vault := map[string]any{"server": issuer.VaultOrigin, "path": issuer.SignPath, "namespace": ManagedHTTPSVaultNamespace,
				"caBundle": []byte("public-bundle"), "auth": auth}
			tt.edit(vault, auth, kube)
			raw, err := json.Marshal(map[string]any{"vault": vault})
			if err != nil {
				t.Fatal(err)
			}
			if err := route.verifyIssuer(managedHTTPSDocument{routeReferenceDocument: routeReferenceDocument{spec: raw}}); !errors.Is(err, ErrManagedHTTPSMismatch) {
				t.Fatalf("route accepted a different signing authority, error %v", err)
			}
		})
	}
}

func managedHTTPSFixtureInputs() (ManagedHTTPSProfile, ManagedHTTPSTarget) {
	const account = "acc0123456789abcdefg"
	const application = "iap-0123456789abcdefg"
	const environment = "ien-0123456789abcdefg"
	profile := ManagedHTTPSProfile{
		InstallationID: "kind", ClusterID: "cluster", GatewayClass: RouteReferenceObject{Name: "envoy", UID: routeReferenceTestUID(1)},
		CertificateRequester: RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: routeReferenceTestUID(2)},
		ControllerName:       "gateway.envoyproxy.io/prt-envoy", EnvoyNamespace: "prt-envoy", ClusterDomain: "cluster.local",
		VaultOrigin: "https://openbao.prt-openbao.svc.cluster.local:8215", VaultPKIMount: ManagedHTTPSVaultPKIMount, VaultAuthMount: ManagedHTTPSVaultAuthMount,
	}
	target := ManagedHTTPSTarget{
		Address:     RouteReferenceAddress{AccountID: account, ProjectID: "project", ApplicationID: application, EnvironmentID: environment},
		ComponentID: "app", Deployment: workloadfence.Object{ClusterID: profile.ClusterID, Namespace: account,
			NamespaceUID: routeReferenceTestUID(3), Name: environment, UID: routeReferenceTestUID(4)},
		ServiceAccountUID: UID(routeReferenceTestUID(5)), Selector: map[string]string{managedHTTPSEnvironmentLabel: environment},
		Port: 8080, ProbePath: "/ready",
	}
	return profile, target
}

func TestManagedHTTPSRouteStableNamesAndScopedResources(t *testing.T) {
	profile, target := managedHTTPSFixtureInputs()
	route, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}
	if route.Hostname() != route.name+".prt-envoy.svc.cluster.local" || !strings.HasPrefix(route.name, "iori-web-") {
		t.Fatalf("Kind endpoint does not resolve to the exact Envoy Service: %s", route.Hostname())
	}
	ns, name, sign := route.Issuer()
	if ns != target.Address.AccountID || name != "bao-"+route.name || sign != ManagedHTTPSVaultPKIMount+"/sign/"+ns+"-"+route.name {
		t.Fatalf("unexpected representation of route-scoped issuer: %s %s %s", ns, name, sign)
	}
	appSA := RouteReferenceObject{Namespace: ns, Name: target.Address.ApplicationID, UID: string(target.ServiceAccountUID)}
	if issuer := route.IssuerPlan(); issuer.ServiceAccount != route.name || issuer.ApplicationServiceAccount != appSA || issuer.Deployment != target.Deployment ||
		issuer.CertificateRequester != profile.CertificateRequester || issuer.HostSuffix != "prt-envoy.svc.cluster.local" {
		t.Fatalf("issuer plan lost the exact route identities: %+v", issuer)
	}

	first := route.Hostname()
	target.Port = 8081
	updated, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil || updated.Hostname() != first {
		t.Fatal("an update to the container port must retain the same hostname")
	}
	other := target
	other.Address.ProjectID = "other-project"
	isolated, err := PlanManagedHTTPSRoute(profile, other)
	if err != nil || isolated.Hostname() == first {
		t.Fatal("another project shares the same hostname")
	}
	profile.ExternalDomain = "apps.fixture.test"
	external, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil || external.Hostname() != route.name+".apps.fixture.test" || external.frontType != "LoadBalancer" {
		t.Fatal("the external profile must derive an exact site hostname and a LoadBalancer")
	}

	target.Selector[managedHTTPSEnvironmentLabel] = "ien-aaaaaaaaaaaaaaaaa"
	manifests, err := route.Manifests()
	if err != nil || len(manifests) != 6 {
		t.Fatalf("manifest count: %d, %v", len(manifests), err)
	}
	for i, raw := range manifests {
		var object struct {
			APIVersion, Kind string
			Metadata         struct {
				Name, Namespace string
				Annotations     map[string]string
				OwnerReferences []managedHTTPSOwnerReference
			}
			Spec json.RawMessage
		}
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		ref := route.objects[i].resource
		if object.APIVersion != ref.version || object.Kind != ref.kind || object.Metadata.Name != ref.name ||
			object.Metadata.Namespace != ns || len(object.Metadata.OwnerReferences) != 1 ||
			object.Metadata.OwnerReferences[0] != route.ownerReference() ||
			object.Metadata.Annotations[managedHTTPSNamespaceUID] != target.Deployment.NamespaceUID {
			t.Fatalf("manifest %d is outside the exact Deployment lifetime: %s", i, raw)
		}
		switch object.Kind {
		case "Service":
			if !route.matchesBackendService(object.Spec) || object.Metadata.Name == route.name {
				t.Fatal("backend Service must be distinct from the Envoy address and bind the sealed selector")
			}
		case "Certificate":
			var certificate struct{ DNSNames []string }
			if err := json.Unmarshal(object.Spec, &certificate); err != nil || len(certificate.DNSNames) != 1 ||
				certificate.DNSNames[0] != first {
				t.Fatal("certificate must request exactly the allocated hostname")
			}
		case "EnvoyProxy":
			if !strings.Contains(string(object.Spec), `"envoyService":{"name":"`+route.name+`","type":"ClusterIP"}`) {
				t.Fatalf("EnvoyProxy does not request the allocated Service name: %s", object.Spec)
			}
		case "NetworkPolicy":
			if !strings.Contains(string(object.Spec), `"kubernetes.io/metadata.name":"prt-envoy"`) ||
				!strings.Contains(string(object.Spec), `"`+managedHTTPSEnvoyGatewayName+`":"`+route.name+`"`) {
				t.Fatalf("backend ingress must restrict the Envoy namespace and exact Gateway: %s", object.Spec)
			}
		}
	}
}

func TestManagedHTTPSRouteRejectsWrongLifetimeAndHost(t *testing.T) {
	for _, edit := range []func(*ManagedHTTPSProfile, *ManagedHTTPSTarget){
		func(p *ManagedHTTPSProfile, _ *ManagedHTTPSTarget) { p.ExternalDomain = "*.fixture.test" },
		func(p *ManagedHTTPSProfile, _ *ManagedHTTPSTarget) { p.ExternalDomain = "127.0.0.1" },
		func(p *ManagedHTTPSProfile, _ *ManagedHTTPSTarget) { p.VaultOrigin += "/other" },
		func(_ *ManagedHTTPSProfile, t *ManagedHTTPSTarget) { t.Deployment.Namespace = "other-account" },
		func(_ *ManagedHTTPSProfile, t *ManagedHTTPSTarget) { t.Deployment.NamespaceUID = t.Deployment.UID },
		func(_ *ManagedHTTPSProfile, t *ManagedHTTPSTarget) { t.ServiceAccountUID = "future-uid" },
		func(_ *ManagedHTTPSProfile, t *ManagedHTTPSTarget) {
			t.Selector[managedHTTPSEnvironmentLabel] = "ien-aaaaaaaaaaaaaaaaa"
		},
		func(_ *ManagedHTTPSProfile, t *ManagedHTTPSTarget) { t.ProbePath = "//other.example.test/" },
	} {
		profile, target := managedHTTPSFixtureInputs()
		edit(&profile, &target)
		if route, err := PlanManagedHTTPSRoute(profile, target); err == nil || route != nil {
			t.Fatal("an invalid tenant, issuer, or hostname was accepted")
		}
	}
}
