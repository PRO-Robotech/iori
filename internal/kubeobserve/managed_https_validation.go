// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"
)

const managedHTTPSCertVersion = managedHTTPSCertGroup + "/v1"

func (p *ManagedHTTPSRoute) gatewayClass() managedHTTPSIdentity {
	ref := p.profile.GatewayClass
	return managedHTTPSIdentity{routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "GatewayClass", "gatewayclasses", "", ref.Name}, ref.UID}
}

func (p *ManagedHTTPSRoute) issuer(uid string) managedHTTPSIdentity {
	namespace, name, _ := p.Issuer()
	return managedHTTPSIdentity{routeReferenceResource{managedHTTPSCertGroup, managedHTTPSCertVersion, "Issuer", "issuers", namespace, name}, uid}
}

func (p *ManagedHTTPSRoute) certificateRequest(revision int64) managedHTTPSIdentity {
	// cert-manager 1.21 StableCertificateRequestName uses Certificate name
	// and issuance revision. These Certificate names fit its short-name path.
	name := p.certificateName() + "-" + strconv.FormatInt(revision, 10)
	return managedHTTPSIdentity{
		resource: routeReferenceResource{managedHTTPSCertGroup, managedHTTPSCertVersion, "CertificateRequest", "certificaterequests", p.target.Address.AccountID, name},
	}
}

func (p *ManagedHTTPSRoute) envoyService() managedHTTPSIdentity {
	return managedHTTPSIdentity{resource: routeReferenceResource{"", "v1", "Service", "services", p.profile.EnvoyNamespace, p.name}}
}

func (p *ManagedHTTPSRoute) matchesDeployment(doc managedHTTPSDocument) bool {
	var spec struct {
		Selector struct {
			MatchLabels      map[string]string
			MatchExpressions []json.RawMessage
		}
		Template struct {
			Metadata struct{ Labels map[string]string }
			Spec     struct {
				ServiceAccountName string
				Containers         []struct {
					Name  string
					Ports []struct {
						ContainerPort uint16
						Protocol      string
					}
					ReadinessProbe struct {
						HTTPGet struct {
							Path, Host, Scheme string
							Port               uint16
						}
					}
				}
			}
		}
	}
	t := p.target
	if json.Unmarshal(doc.spec, &spec) != nil || doc.stamp.generation == 0 ||
		doc.annotations[WorkloadSlotNamespaceUIDAnnotation] != t.Deployment.NamespaceUID ||
		doc.annotations[WorkloadSlotServiceAccountUIDAnnotation] != string(t.ServiceAccountUID) ||
		!maps.Equal(spec.Selector.MatchLabels, t.Selector) || len(spec.Selector.MatchExpressions) != 0 ||
		spec.Template.Spec.ServiceAccountName != t.Address.ApplicationID {
		return false
	}
	for key, value := range t.Selector {
		if actual, present := spec.Template.Metadata.Labels[key]; !present || actual != value {
			return false
		}
	}
	for _, app := range spec.Template.Spec.Containers {
		if app.Name == "app" {
			probe := app.ReadinessProbe.HTTPGet
			return len(app.Ports) == 1 && app.Ports[0].ContainerPort == t.Port &&
				(app.Ports[0].Protocol == "" || app.Ports[0].Protocol == "TCP") &&
				probe.Path == t.ProbePath && probe.Host == "" && probe.Port == t.Port && (probe.Scheme == "" || probe.Scheme == "HTTP")
		}
	}
	return false
}

func (p *ManagedHTTPSRoute) verifyResources(docs map[string]managedHTTPSDocument, class managedHTTPSDocument) error {
	for _, obj := range p.objects {
		kind := obj.resource.kind
		doc := docs[kind]
		var valid bool
		switch kind {
		case "NetworkPolicy", "EnvoyProxy", "Certificate":
			valid = managedHTTPSExactSpec(kind, doc.spec, obj.spec)
		case "Service":
			valid = p.matchesBackendService(doc.spec)
		case "Gateway":
			valid = p.matchesGateway(doc.spec)
		case "HTTPRoute":
			valid = true // verifyHTTPRoute checks the complete match and backend below.
		}
		if !valid {
			return fmt.Errorf("%w: %s spec", ErrManagedHTTPSMismatch, kind)
		}
	}
	var classSpec struct{ ControllerName string }
	if json.Unmarshal(class.spec, &classSpec) != nil || classSpec.ControllerName != p.profile.ControllerName {
		return fmt.Errorf("%w: GatewayClass controller", ErrManagedHTTPSMismatch)
	}
	gateway, route := docs["Gateway"], docs["HTTPRoute"]
	if gateway.stamp.generation == 0 || route.stamp.generation == 0 {
		return fmt.Errorf("%w: Gateway or HTTPRoute generation is absent", ErrManagedHTTPSMismatch)
	}
	account := p.target.Address.AccountID
	binding := RouteReferenceBinding{
		HTTPRoute:    RouteReferenceObject{Namespace: account, Name: p.name, UID: route.stamp.uid},
		Gateway:      RouteReferenceObject{Namespace: account, Name: p.name, UID: gateway.stamp.uid},
		Service:      RouteReferenceObject{Namespace: account, Name: p.backendName(), UID: docs["Service"].stamp.uid},
		GatewayClass: p.profile.GatewayClass, ControllerName: p.profile.ControllerName,
		ListenerName: managedHTTPSListener, Hostname: p.hostname, TLSSecretName: p.certificateName(),
		BackendProtocol: "http", ServicePort: p.target.Port,
	}
	state := verifyRouteClassStatus(class.routeReferenceDocument)
	if err := managedHTTPSRouteState(state, "GatewayClass"); err != nil {
		return err
	}
	state = verifyRouteGateway(gateway.routeReferenceDocument, binding)
	if err := managedHTTPSRouteState(state, "Gateway listener"); err != nil {
		return err
	}
	var status struct {
		Listeners []struct {
			Name           string
			AttachedRoutes int
		}
	}
	if json.Unmarshal(gateway.status, &status) != nil || len(status.Listeners) != 1 ||
		status.Listeners[0].Name != managedHTTPSListener || status.Listeners[0].AttachedRoutes != 1 {
		return fmt.Errorf("%w: Gateway listener requires exactly one attached HTTPRoute", ErrManagedHTTPSPending)
	}
	return managedHTTPSRouteState(verifyHTTPRoute(route.routeReferenceDocument, binding), "HTTPRoute")
}

func managedHTTPSRouteState(state RouteReferenceState, subject string) error {
	switch state {
	case RouteReferenceConfirmed:
		return nil
	case RouteReferenceMismatch:
		return fmt.Errorf("%w: %s", ErrManagedHTTPSMismatch, subject)
	default:
		return fmt.Errorf("%w: %s", ErrManagedHTTPSPending, subject)
	}
}

func managedHTTPSExactSpec(kind string, raw json.RawMessage, spec map[string]any) bool {
	var actual, expected map[string]any
	desired, err := json.Marshal(spec)
	if err != nil || json.Unmarshal(desired, &expected) != nil || json.Unmarshal(raw, &actual) != nil {
		return false
	}
	// Kubernetes and the installed CRDs may add these benign defaults.
	// Reject any other spec drift, including extra SANs and Envoy patches.
	switch kind {
	case "Certificate":
		if actual["isCA"] == false {
			delete(actual, "isCA")
		}
		if actual["encodeUsagesInRequest"] == true {
			delete(actual, "encodeUsagesInRequest")
		}
	case "EnvoyProxy":
		if reflect.DeepEqual(actual["logging"], map[string]any{"level": map[string]any{"default": "warn"}}) {
			delete(actual, "logging")
		}
		provider, _ := actual["provider"].(map[string]any)
		kube, _ := provider["kubernetes"].(map[string]any)
		service, _ := kube["envoyService"].(map[string]any)
		if service["externalTrafficPolicy"] == "Local" {
			delete(service, "externalTrafficPolicy")
		}
	}
	return reflect.DeepEqual(actual, expected)
}

func (p *ManagedHTTPSRoute) matchesGateway(raw json.RawMessage) bool {
	var spec struct {
		GatewayClassName string
		Listeners        []json.RawMessage
		Infrastructure   struct {
			ParametersRef struct{ Group, Kind, Name string }
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || spec.GatewayClassName != p.profile.GatewayClass.Name || len(spec.Listeners) != 1 {
		return false
	}
	ref := spec.Infrastructure.ParametersRef
	return ref.Group == managedHTTPSEnvoyGroup && ref.Kind == "EnvoyProxy" && ref.Name == p.name
}

type managedHTTPSService struct {
	Type, ClusterIP, ExternalName string
	ClusterIPs, ExternalIPs       []string
	Selector                      map[string]string
	Ports                         []struct {
		Name, Protocol   string
		Port, TargetPort uint16
	}
}

func (p *ManagedHTTPSRoute) matchesBackendService(raw json.RawMessage) bool {
	var spec managedHTTPSService
	if json.Unmarshal(raw, &spec) != nil || spec.Type != "ClusterIP" || !maps.Equal(spec.Selector, p.target.Selector) ||
		len(spec.Ports) != 1 || verifyRouteService(raw, p.target.Port) != RouteReferenceConfirmed {
		return false
	}
	port := spec.Ports[0]
	return port.Name == "http" && port.TargetPort == p.target.Port
}

func (p *ManagedHTTPSRoute) verifyEnvoyService(front managedHTTPSDocument) ([]netip.Addr, error) {
	// With Envoy's ControllerNamespace mode the generated Service is owned
	// by the cluster-scoped GatewayClass and labeled with its exact Gateway.
	class := p.profile.GatewayClass
	owner := managedHTTPSOwnerReference{APIVersion: routeGatewayVersion, Kind: "GatewayClass", Name: class.Name, UID: class.UID}
	var spec managedHTTPSService
	if !slices.Equal(front.owners, []managedHTTPSOwnerReference{owner}) || json.Unmarshal(front.spec, &spec) != nil ||
		spec.Type != p.frontType || spec.ExternalName != "" || len(spec.ExternalIPs) != 0 ||
		len(spec.Ports) != 1 || spec.Ports[0].Port != 443 || spec.Ports[0].Protocol != "TCP" || spec.Ports[0].TargetPort == 0 {
		return nil, fmt.Errorf("%w: Envoy Service", ErrManagedHTTPSMismatch)
	}
	for key, value := range p.envoySelector() {
		if front.labels[key] != value || spec.Selector[key] != value {
			return nil, fmt.Errorf("%w: Envoy Service Gateway selector", ErrManagedHTTPSMismatch)
		}
	}
	if p.frontType != "ClusterIP" {
		return nil, nil // The site supplies DNS for its LoadBalancer.
	}
	if len(spec.ClusterIPs) == 0 || len(spec.ClusterIPs) > 2 || spec.ClusterIPs[0] != spec.ClusterIP {
		return nil, fmt.Errorf("%w: Envoy Service ClusterIPs", ErrManagedHTTPSMismatch)
	}
	addresses := make([]netip.Addr, 0, len(spec.ClusterIPs))
	for _, raw := range spec.ClusterIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
			return nil, fmt.Errorf("%w: Envoy Service ClusterIP", ErrManagedHTTPSMismatch)
		}
		addresses = append(addresses, ip.Unmap())
	}
	return addresses, nil
}

func (p *ManagedHTTPSRoute) verifyIssuer(issuer managedHTTPSDocument) error {
	var spec struct {
		Vault struct {
			Server, Path, Namespace string
			CABundle                []byte
			Auth                    struct {
				Kubernetes struct {
					MountPath, Role   string
					ServiceAccountRef struct{ Name string }
				}
			}
		}
	}
	_, issuerName, signPath := p.Issuer()
	decoder := json.NewDecoder(bytes.NewReader(issuer.spec))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || spec.Vault.Server != p.profile.VaultOrigin || spec.Vault.Path != signPath ||
		spec.Vault.Namespace != ManagedHTTPSVaultNamespace ||
		spec.Vault.Auth.Kubernetes.Role != issuerName || spec.Vault.Auth.Kubernetes.ServiceAccountRef.Name != p.name ||
		spec.Vault.Auth.Kubernetes.MountPath != p.profile.VaultAuthMount || len(spec.Vault.CABundle) == 0 {
		return fmt.Errorf("%w: OpenBao Issuer", ErrManagedHTTPSMismatch)
	}
	var status struct{ Conditions []routeReferenceCondition }
	if json.Unmarshal(issuer.status, &status) != nil || issuer.stamp.generation == 0 {
		return ErrManagedHTTPSPending
	}
	return managedHTTPSRouteState(checkRouteConditions(status.Conditions, issuer.stamp.generation,
		routeConditionRequirement{kind: "Ready", status: "True"}), "OpenBao Issuer")
}

type managedHTTPSCertificateRevision struct {
	revision            int64
	notBefore, notAfter time.Time
}

func (p *ManagedHTTPSRoute) certificateRevision(certificate managedHTTPSDocument) (managedHTTPSCertificateRevision, error) {
	var status struct {
		Revision            int64
		NotBefore, NotAfter time.Time
		Conditions          []routeReferenceCondition
	}
	if json.Unmarshal(certificate.status, &status) != nil || certificate.stamp.generation == 0 ||
		status.Revision < 1 || status.NotBefore.IsZero() || !status.NotBefore.Before(status.NotAfter) {
		return managedHTTPSCertificateRevision{}, ErrManagedHTTPSPending
	}
	state := checkRouteConditions(status.Conditions, certificate.stamp.generation, routeConditionRequirement{kind: "Ready", status: "True"})
	if err := managedHTTPSRouteState(state, "Certificate"); err != nil {
		return managedHTTPSCertificateRevision{}, err
	}
	return managedHTTPSCertificateRevision{revision: status.Revision, notBefore: status.NotBefore, notAfter: status.NotAfter}, nil
}

func (p *ManagedHTTPSRoute) verifyCertificateRequest(current managedHTTPSCertificateRevision, certUID string,
	request managedHTTPSDocument,
) (*x509.Certificate, error) {
	var spec struct {
		IssuerRef     managedHTTPSIssuerRef
		Username, UID string
		IsCA          bool
	}
	var status struct {
		Certificate []byte
		Conditions  []routeReferenceCondition
	}
	owner := managedHTTPSOwnerReference{APIVersion: managedHTTPSCertVersion, Kind: "Certificate", Name: p.certificateName(), UID: certUID}
	requester := p.profile.CertificateRequester
	if !slices.Equal(request.owners, []managedHTTPSOwnerReference{owner}) ||
		request.annotations["cert-manager.io/certificate-name"] != p.certificateName() ||
		request.annotations["cert-manager.io/certificate-revision"] != strconv.FormatInt(current.revision, 10) ||
		json.Unmarshal(request.spec, &spec) != nil || spec.IsCA || spec.IssuerRef != p.issuerRef() ||
		spec.Username != "system:serviceaccount:"+requester.Namespace+":"+requester.Name || spec.UID != requester.UID {
		return nil, fmt.Errorf("%w: CertificateRequest identity", ErrManagedHTTPSMismatch)
	}
	if json.Unmarshal(request.status, &status) != nil {
		return nil, ErrManagedHTTPSPending
	}
	conditions := make(map[string]routeReferenceCondition, len(status.Conditions))
	for _, condition := range status.Conditions {
		if _, found := conditions[condition.Type]; found {
			return nil, ErrManagedHTTPSPending
		}
		conditions[condition.Type] = condition
	}
	if conditions["Ready"].Status != "True" || conditions["Ready"].Reason != "Issued" ||
		conditions["Approved"].Status != "True" || conditions["Denied"].Type != "" {
		return nil, fmt.Errorf("%w: CertificateRequest issuance", ErrManagedHTTPSPending)
	}
	block, _ := pem.Decode(status.Certificate)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		return nil, fmt.Errorf("%w: CertificateRequest certificate", ErrManagedHTTPSMismatch)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || leaf.Subject.CommonName != "" || !leaf.NotBefore.Equal(current.notBefore) ||
		!leaf.NotAfter.Equal(current.notAfter) || !exactManagedHTTPSSAN(leaf, p.hostname) ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || len(leaf.UnknownExtKeyUsage) != 0 {
		return nil, fmt.Errorf("%w: managed HTTPS certificate identity", ErrManagedHTTPSMismatch)
	}
	return leaf, nil
}

func exactManagedHTTPSSAN(certificate *x509.Certificate, host string) bool {
	oid := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oid) {
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(extension.Value, &names)
			return err == nil && len(rest) == 0 && len(names) == 1 && names[0].Class == asn1.ClassContextSpecific &&
				names[0].Tag == 2 && !names[0].IsCompound && string(names[0].Bytes) == host
		}
	}
	return false
}
