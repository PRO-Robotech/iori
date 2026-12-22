// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"maps"
	"net/url"
	"strings"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	managedHTTPSListener         = "https"
	managedHTTPSCertGroup        = "cert-manager.io"
	managedHTTPSEnvoyGroup       = "gateway.envoyproxy.io"
	managedHTTPSEnvironmentLabel = "iori.pro-robotech.io/environment-id"
	managedHTTPSNamespaceUID     = "iori.pro-robotech.io/route-namespace-uid"
	managedHTTPSRouteAnnotation  = "iori.pro-robotech.io/managed-route-id"
	managedHTTPSEnvoyGatewayName = "gateway.envoyproxy.io/owning-gateway-name"
	managedHTTPSEnvoyGatewayNS   = "gateway.envoyproxy.io/owning-gateway-namespace"

	ManagedHTTPSVaultNamespace = "iori-managed-https"
	ManagedHTTPSVaultPKIMount  = "pki-managed-https"
	ManagedHTTPSVaultAuthMount = "/v1/auth/k8s-managed-https"
)

// ManagedHTTPSProfile pins the GatewayClass and cert-manager identity.
// The OpenBao mount contains a signing role per exact hostname. The default Kind
// hostname is the Envoy dataplane Service DNS name in ControllerNamespace
// mode. A site may configure a separate workload DNS zone for LoadBalancers.
type ManagedHTTPSProfile struct {
	InstallationID, ClusterID                  string
	GatewayClass, CertificateRequester         RouteReferenceObject
	ControllerName, EnvoyNamespace             string
	ClusterDomain, ExternalDomain              string
	VaultOrigin, VaultPKIMount, VaultAuthMount string
}

// ManagedHTTPSTarget comes from an authorized native workload assignment.
// Deployment and ServiceAccountUID pin its committed Kubernetes lifetimes.
// Selector is the complete approved Deployment matchLabels. The authorized
// component defines its numeric container port and HTTP readiness path.
type ManagedHTTPSTarget struct {
	Address           RouteReferenceAddress
	ComponentID       string
	Deployment        workloadfence.Object
	ServiceAccountUID UID
	Selector          map[string]string
	Port              uint16
	ProbePath         string
}

type ManagedHTTPSRoute struct {
	profile   ManagedHTTPSProfile
	target    ManagedHTTPSTarget
	name      string
	hostname  string
	frontType string
	objects   []managedHTTPSObject
}

type managedHTTPSObject struct {
	resource routeReferenceResource
	spec     map[string]any
}

// PlanManagedHTTPSRoute declares one exact host for one web component.
// Updating a workload revision or port keeps the same hostname. The caller
// binds resource creation and readback to independently recorded UIDs.
func PlanManagedHTTPSRoute(profile ManagedHTTPSProfile, target ManagedHTTPSTarget) (*ManagedHTTPSRoute, error) {
	if !profile.valid() || !target.valid(profile.ClusterID) {
		return nil, ErrInvalidConfig
	}
	address := target.Address
	name := managedroute.Name(profile.InstallationID, profile.ClusterID, address.AccountID,
		address.ProjectID, address.ApplicationID, address.EnvironmentID, target.ComponentID)
	host, frontType := name+"."+profile.EnvoyNamespace+".svc."+profile.ClusterDomain, "ClusterIP"
	if profile.ExternalDomain != "" {
		host, frontType = name+"."+profile.ExternalDomain, "LoadBalancer"
	}
	if !routeReferenceHostname(host) {
		return nil, ErrInvalidConfig
	}
	target.Selector = maps.Clone(target.Selector)
	route := &ManagedHTTPSRoute{profile: profile, target: target, name: name, hostname: host, frontType: frontType}
	route.objects = route.buildObjects()
	return route, nil
}

func (p ManagedHTTPSProfile) valid() bool {
	domain, controller, qualified := strings.Cut(p.ControllerName, "/")
	issuerURL, err := url.Parse(p.VaultOrigin)
	return p.VaultAuthMount == ManagedHTTPSVaultAuthMount && p.VaultPKIMount == ManagedHTTPSVaultPKIMount &&
		jwsv1.ValidID(p.InstallationID) && jwsv1.ValidID(p.ClusterID) &&
		p.GatewayClass.valid("") && nameform.OK(p.CertificateRequester.Namespace) &&
		p.CertificateRequester.valid(p.CertificateRequester.Namespace) &&
		nameform.OK(p.EnvoyNamespace) && qualified && dnsSubdomain(domain) && visibleASCII(controller, 253) &&
		len(p.ControllerName) <= 253 && routeReferenceHostname(p.ClusterDomain) &&
		(p.ExternalDomain == "" || routeReferenceHostname(p.ExternalDomain)) &&
		err == nil && issuerURL.Scheme == "https" && routeReferenceHostname(issuerURL.Hostname()) && issuerURL.User == nil &&
		issuerURL.Path == "" && !issuerURL.ForceQuery && issuerURL.RawQuery == "" && issuerURL.Fragment == ""
}

func (t ManagedHTTPSTarget) valid(cluster string) bool {
	address, deployment := t.Address, t.Deployment
	_, selectorOK := equalitySelector(t.Selector)
	return nameform.OK(address.AccountID) && jwsv1.ValidID(address.ProjectID) &&
		jwsv1.ValidApplicationID(address.ApplicationID) && jwsv1.ValidEnvironmentID(address.EnvironmentID) &&
		nameform.OK(t.ComponentID) && t.Port != 0 && managedroute.ValidProbePath(t.ProbePath) &&
		deployment.ClusterID == cluster && deployment.Namespace == address.AccountID && dnsSubdomain(deployment.Name) &&
		routeReferenceUID(deployment.NamespaceUID) && routeReferenceUID(deployment.UID) && routeReferenceUID(string(t.ServiceAccountUID)) &&
		deployment.NamespaceUID != deployment.UID && deployment.NamespaceUID != string(t.ServiceAccountUID) &&
		deployment.UID != string(t.ServiceAccountUID) && selectorOK && t.Selector[managedHTTPSEnvironmentLabel] == address.EnvironmentID
}

// Hostname is the allocated DNS name for routing and certificate issuance.
// The observer supplies the endpoint after serving TLS is verified.
func (p *ManagedHTTPSRoute) Hostname() string { return p.hostname }

// Issuer identifies the namespaced cert-manager Issuer and its OpenBao sign
// path. The path matches only the authenticated Kubernetes namespace and
// route ServiceAccount in the PKI signer's policy template.
func (p *ManagedHTTPSRoute) Issuer() (namespace, name, signPath string) {
	namespace = p.target.Address.AccountID
	return namespace, "bao-" + p.name, p.profile.VaultPKIMount + "/sign/" + namespace + "-" + p.name
}

// ManagedHTTPSIssuerPlan contains the names and pinned Kubernetes lifetimes
// the isolated PKI owner needs to enroll this route.
type ManagedHTTPSIssuerPlan struct {
	Namespace, Name, ServiceAccount, SignPath string
	Hostname, HostSuffix, VaultOrigin         string
	Deployment                                workloadfence.Object
	// The application SA is independent of both the signing credential
	// and cert-manager. Its UID stays in the owner's durable receipt.
	ApplicationServiceAccount RouteReferenceObject
	CertificateRequester      RouteReferenceObject
}

func (p *ManagedHTTPSRoute) IssuerPlan() ManagedHTTPSIssuerPlan {
	if p == nil || p.name == "" {
		return ManagedHTTPSIssuerPlan{}
	}
	namespace, name, signPath := p.Issuer()
	return ManagedHTTPSIssuerPlan{
		Namespace: namespace, Name: name, ServiceAccount: p.name, SignPath: signPath,
		Hostname: p.hostname, HostSuffix: strings.TrimPrefix(p.hostname, p.name+"."), VaultOrigin: p.profile.VaultOrigin,
		Deployment: p.target.Deployment,
		ApplicationServiceAccount: RouteReferenceObject{
			Namespace: namespace, Name: p.target.Address.ApplicationID, UID: string(p.target.ServiceAccountUID),
		},
		CertificateRequester: p.profile.CertificateRequester,
	}
}

func (p *ManagedHTTPSRoute) backendName() string     { return p.name + "-upstream" }
func (p *ManagedHTTPSRoute) certificateName() string { return p.name + "-tls" }

type managedHTTPSOwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

func (p *ManagedHTTPSRoute) ownerReference() managedHTTPSOwnerReference {
	d := p.target.Deployment
	return managedHTTPSOwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: d.Name, UID: d.UID}
}

func (p *ManagedHTTPSRoute) annotations(kind, httpRouteCreateID string) map[string]string {
	annotations := map[string]string{
		managedHTTPSRouteAnnotation: p.name, managedHTTPSNamespaceUID: p.target.Deployment.NamespaceUID,
		routeApplicationAnnotation: p.target.Address.ApplicationID,
	}
	if kind == "Gateway" || kind == "EnvoyProxy" || (kind == "HTTPRoute" && httpRouteCreateID != "") {
		annotations[managedHTTPSAccessLogAnnotation] = p.accessLogBinding(kind, httpRouteCreateID)
	}
	return annotations
}

func (p *ManagedHTTPSRoute) owns(kind string, doc managedHTTPSDocument, httpRouteCreateID string) bool {
	return (kind != "HTTPRoute" || jwsv1.ValidJTI(httpRouteCreateID)) &&
		len(doc.owners) == 1 && doc.owners[0] == p.ownerReference() &&
		maps.Equal(doc.annotations, p.annotations(kind, httpRouteCreateID))
}

func (p *ManagedHTTPSRoute) envoySelector() map[string]string {
	return map[string]string{managedHTTPSEnvoyGatewayName: p.name, managedHTTPSEnvoyGatewayNS: p.target.Address.AccountID}
}

func (p *ManagedHTTPSRoute) issuerRef() managedHTTPSIssuerRef {
	_, name, _ := p.Issuer()
	return managedHTTPSIssuerRef{Group: managedHTTPSCertGroup, Kind: "Issuer", Name: name}
}

type managedHTTPSIssuerRef struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
}

// Manifests returns the plan in dependency order. The admitted CREATE path
// must establish each UID and supply the durable CREATE ID for the HTTPRoute.
// The ingress policy relies on tenant workloads having no permission to
// create policies or manipulate the routing objects.
func (p *ManagedHTTPSRoute) Manifests() ([]json.RawMessage, error) {
	if p == nil || len(p.objects) == 0 {
		return nil, ErrInvalidConfig
	}
	result := make([]json.RawMessage, 0, len(p.objects))
	for _, item := range p.objects {
		body, err := p.manifest(item.resource, item.spec, "")
		if err != nil {
			return nil, err
		}
		result = append(result, body)
	}
	return result, nil
}

// HTTPRouteCreateManifest returns the exact HTTPRoute manifest for a CREATE
// preparation whose ID the trusted writer has reserved for that lifetime.
func (p *ManagedHTTPSRoute) HTTPRouteCreateManifest(createID string) (json.RawMessage, error) {
	if p == nil || !jwsv1.ValidJTI(createID) {
		return nil, ErrInvalidConfig
	}
	for _, item := range p.objects {
		if item.resource.kind == "HTTPRoute" {
			return p.manifest(item.resource, item.spec, createID)
		}
	}
	return nil, ErrInvalidConfig
}

func (p *ManagedHTTPSRoute) manifest(ref routeReferenceResource, spec any, httpRouteCreateID string) (json.RawMessage, error) {
	return json.Marshal(map[string]any{
		"apiVersion": ref.version, "kind": ref.kind,
		"metadata": map[string]any{
			"name": ref.name, "namespace": ref.namespace, "annotations": p.annotations(ref.kind, httpRouteCreateID),
			"ownerReferences": []managedHTTPSOwnerReference{p.ownerReference()},
		},
		"spec": spec,
	})
}

func (p *ManagedHTTPSRoute) buildObjects() []managedHTTPSObject {
	namespace := p.target.Address.AccountID
	networkPolicy := map[string]any{
		"podSelector": map[string]any{"matchLabels": p.target.Selector},
		"policyTypes": []string{"Ingress"},
		"ingress": []any{map[string]any{
			"from": []any{map[string]any{
				"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": p.profile.EnvoyNamespace}},
				"podSelector":       map[string]any{"matchLabels": p.envoySelector()},
			}},
			"ports": []any{map[string]any{"protocol": "TCP", "port": p.target.Port}},
		}},
	}
	service := map[string]any{
		"type": "ClusterIP", "selector": p.target.Selector,
		"ports": []any{map[string]any{"name": "http", "protocol": "TCP", "port": p.target.Port, "targetPort": p.target.Port}},
	}
	certificate := map[string]any{
		"dnsNames": []string{p.hostname}, "issuerRef": p.issuerRef(), "secretName": p.certificateName(),
		"duration": "24h0m0s", "renewBefore": "8h0m0s", "revisionHistoryLimit": 3,
		"privateKey": map[string]any{"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"},
		"usages":     []string{"digital signature", "server auth"},
	}
	proxy := map[string]any{
		"mergeType": "StrategicMerge",
		"provider": map[string]any{
			"type": "Kubernetes", "kubernetes": map[string]any{"envoyService": map[string]any{"name": p.name, "type": p.frontType}},
		},
		"telemetry": map[string]any{"accessLog": p.accessLog()},
	}
	gateway := map[string]any{
		"gatewayClassName": p.profile.GatewayClass.Name,
		"infrastructure": map[string]any{
			"parametersRef": map[string]any{"group": managedHTTPSEnvoyGroup, "kind": "EnvoyProxy", "name": p.name},
		},
		"listeners": []any{map[string]any{
			"name": managedHTTPSListener, "hostname": p.hostname, "port": 443, "protocol": "HTTPS",
			"tls": map[string]any{
				"mode": "Terminate", "certificateRefs": []any{map[string]any{"group": "", "kind": "Secret", "name": p.certificateName()}},
			},
			"allowedRoutes": map[string]any{
				"namespaces": map[string]any{"from": "Same"}, "kinds": []any{map[string]any{"group": routeGatewayGroup, "kind": "HTTPRoute"}},
			},
		}},
	}
	route := map[string]any{
		"hostnames": []string{p.hostname},
		"parentRefs": []any{map[string]any{
			"group": routeGatewayGroup, "kind": "Gateway", "name": p.name, "sectionName": managedHTTPSListener,
		}},
		"rules": []any{map[string]any{"backendRefs": []any{map[string]any{
			"group": "", "kind": "Service", "name": p.backendName(), "port": p.target.Port,
		}}}},
	}
	return []managedHTTPSObject{
		{routeReferenceResource{"networking.k8s.io", "networking.k8s.io/v1", "NetworkPolicy", "networkpolicies", namespace, p.name}, networkPolicy},
		{routeReferenceResource{"", "v1", "Service", "services", namespace, p.backendName()}, service},
		{routeReferenceResource{managedHTTPSCertGroup, "cert-manager.io/v1", "Certificate", "certificates", namespace, p.certificateName()}, certificate},
		{routeReferenceResource{managedHTTPSEnvoyGroup, "gateway.envoyproxy.io/v1alpha1", "EnvoyProxy", "envoyproxies", namespace, p.name}, proxy},
		{routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "Gateway", "gateways", namespace, p.name}, gateway},
		{routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "HTTPRoute", "httproutes", namespace, p.name}, route},
	}
}
