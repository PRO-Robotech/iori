// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	routeGatewayGroup          = "gateway.networking.k8s.io"
	routeGatewayVersion        = routeGatewayGroup + "/v1"
	routeApplicationAnnotation = "iori.pro-robotech.io/application-id"
	maxRouteReferenceBindings  = 32
	maxRouteReferenceBytes     = 1 << 20
	maxRouteReferenceWaveBytes = 16 << 20
)

type RouteReferenceAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type RouteReferenceObject struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// RouteReferenceBinding is a trusted operator-published mapping of one
// logical reference to an exact charted HTTPS route with an HTTP backend.
// Its object identities and logical version come from the installation.
type RouteReferenceBinding struct {
	InstallationID  string                `json:"installationId"`
	Address         RouteReferenceAddress `json:"address"`
	ComponentID     string                `json:"componentId"`
	RouteID         string                `json:"routeId"`
	RouteVersion    string                `json:"routeVersion"`
	HTTPRoute       RouteReferenceObject  `json:"httpRoute"`
	Gateway         RouteReferenceObject  `json:"gateway"`
	GatewayClass    RouteReferenceObject  `json:"gatewayClass"`
	Service         RouteReferenceObject  `json:"service"`
	ControllerName  string                `json:"controllerName"`
	ListenerName    string                `json:"listenerName"`
	Hostname        string                `json:"hostname"`
	TLSSecretName   string                `json:"tlsSecretName"`
	BackendProtocol string                `json:"backendProtocol"`
	ServicePort     uint16                `json:"servicePort"`
}

func (b RouteReferenceBinding) Valid() bool {
	account := b.Address.AccountID
	domain, path, qualified := strings.Cut(b.ControllerName, "/")
	if !jwsv1.ValidID(b.InstallationID) || strings.ContainsRune(b.InstallationID, '~') ||
		!nameform.OK(account) || !jwsv1.ValidID(b.Address.ProjectID) ||
		!jwsv1.ValidApplicationID(b.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(b.Address.EnvironmentID) ||
		!nameform.OK(b.ComponentID) || !jwsv1.ValidID(b.RouteID) || !jwsv1.ValidID(b.RouteVersion) ||
		!nameform.OK(b.ListenerName) || !routeReferenceHostname(b.Hostname) ||
		!qualified || !dnsSubdomain(domain) || !visibleASCII(path, 253) || len(b.ControllerName) > 253 ||
		!dnsSubdomain(b.TLSSecretName) || b.BackendProtocol != "http" || b.ServicePort == 0 {
		return false
	}
	return b.HTTPRoute.valid(account) && b.Gateway.valid(account) && b.Service.valid(account) && b.GatewayClass.valid("")
}

func (o RouteReferenceObject) valid(namespace string) bool {
	return o.Namespace == namespace && dnsSubdomain(o.Name) && routeReferenceUID(o.UID)
}

func routeReferenceUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func routeReferenceHostname(hostname string) bool {
	if len(hostname) > 253 || !strings.ContainsRune(hostname, '.') {
		return false
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return false
	}
	for _, part := range strings.Split(hostname, ".") {
		if !nameform.OK(part) {
			return false
		}
	}
	return true
}

type RouteReferenceState uint8

const (
	RouteReferenceUnavailable RouteReferenceState = iota
	RouteReferenceMismatch
	RouteReferenceConfirmed
)

type RouteReferenceReaderConfig struct {
	Origin      string
	RootCAs     *x509.CertPool
	Credentials CredentialProvider
	Timeout     time.Duration
}

// RouteReferenceReader reads only the exact objects from trusted bindings.
// The reader's credential needs get on these HTTPRoutes, Gateways, Services
// and GatewayClasses.
type RouteReferenceReader struct {
	origin      url.URL
	client      *http.Client
	credentials CredentialProvider
	timeout     time.Duration
}

func NewRouteReferenceReader(config RouteReferenceReaderConfig) (*RouteReferenceReader, error) {
	endpoint, client, err := newPinnedKubernetesClient(config.Origin, config.RootCAs, config.Credentials, config.Timeout)
	if err != nil {
		return nil, err
	}
	return &RouteReferenceReader{origin: endpoint, client: client, credentials: config.Credentials, timeout: config.Timeout}, nil
}

func (r *RouteReferenceReader) Close() error {
	if r != nil && r.client != nil {
		r.client.CloseIdleConnections()
	}
	return nil
}

type routeReferenceResource struct {
	group, version, kind, plural string
	namespace, name              string
}

type routeReferenceResources struct {
	route, gateway, class, service routeReferenceResource
}

func (b RouteReferenceBinding) resources() routeReferenceResources {
	return routeReferenceResources{
		route:   routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "HTTPRoute", "httproutes", b.HTTPRoute.Namespace, b.HTTPRoute.Name},
		gateway: routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "Gateway", "gateways", b.Gateway.Namespace, b.Gateway.Name},
		class:   routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "GatewayClass", "gatewayclasses", "", b.GatewayClass.Name},
		service: routeReferenceResource{"", "v1", "Service", "services", b.Service.Namespace, b.Service.Name},
	}
}

func (r routeReferenceResource) path() string {
	api := "/api/" + r.version
	if r.group != "" {
		api = "/apis/" + r.version
	}
	if r.namespace != "" {
		api += "/namespaces/" + r.namespace
	}
	return api + "/" + r.plural + "/" + r.name
}

type routeReferenceStamp struct {
	uid        string
	revision   ResourceVersion
	generation uint64
	deleting   bool
	digest     [sha256.Size]byte
}

type routeReferenceDocument struct {
	stamp       routeReferenceStamp
	annotations podLabels
	spec        json.RawMessage
	status      json.RawMessage
}

// Check gives one decision per binding in input order. A second wave of exact
// current reads makes the first wave a coherent observation. A changed UID or
// opaque resourceVersion invalidates the entire batch, even when the spec
// returned to its earlier contents. Conditions are Kubernetes control-plane
// observations. This operation needs neither serving Pods nor EndpointSlices.
func (r *RouteReferenceReader) Check(ctx context.Context, bindings []RouteReferenceBinding) ([]RouteReferenceState, error) {
	if r == nil || r.client == nil || len(bindings) == 0 || len(bindings) > maxRouteReferenceBindings {
		return nil, ErrInvalidConfig
	}
	ordered := make([]routeReferenceResource, 0, len(bindings)*4)
	docs := make(map[routeReferenceResource]routeReferenceDocument)
	for _, binding := range bindings {
		if !binding.Valid() || binding.InstallationID != bindings[0].InstallationID || binding.Address != bindings[0].Address {
			return nil, ErrInvalidConfig
		}
		resources := binding.resources()
		for _, resource := range [...]routeReferenceResource{resources.route, resources.gateway, resources.class, resources.service} {
			if _, present := docs[resource]; !present {
				ordered = append(ordered, resource)
				docs[resource] = routeReferenceDocument{}
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return nil, err
	}
	remaining := maxRouteReferenceWaveBytes
	for _, resource := range ordered {
		doc, size, err := r.readRouteReference(ctx, credential, resource, remaining)
		if err != nil {
			return nil, err
		}
		remaining -= size
		docs[resource] = doc
	}
	decisions := make([]RouteReferenceState, len(bindings))
	for index, binding := range bindings {
		refs := binding.resources()
		decisions[index] = verifyRouteReference(binding, docs[refs.route], docs[refs.gateway], docs[refs.class], docs[refs.service])
	}
	remaining = maxRouteReferenceWaveBytes
	for _, resource := range ordered {
		doc, size, err := r.readRouteReference(ctx, credential, resource, remaining)
		if err != nil {
			return nil, err
		}
		remaining -= size
		if doc.stamp != docs[resource].stamp {
			return nil, fmt.Errorf("%w: route reference changed during observation", ErrUnavailable)
		}
	}
	if ctx.Err() != nil {
		return nil, unavailable(ctx)
	}
	return decisions, nil
}

func (r *RouteReferenceReader) readRouteReference(ctx context.Context, credential string, want routeReferenceResource,
	remaining int,
) (routeReferenceDocument, int, error) {
	var doc routeReferenceDocument
	if remaining <= 0 {
		return doc, 0, ErrLimit
	}
	endpoint := r.origin
	endpoint.Path = want.path()
	raw, status, err := readKubernetesJSONResponse(ctx, r.client, endpoint, credential, min(remaining, maxRouteReferenceBytes), true)
	if err != nil {
		return doc, 0, err
	}
	if status == http.StatusNotFound {
		if !routeReferenceNotFound(raw, want) {
			return doc, 0, ErrInvalidResponse
		}
		return doc, len(raw), nil
	}
	var kind, version, namespace, name string
	var metadata json.RawMessage
	var deletionTimestamp *time.Time
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &doc.spec, "status": &doc.status,
	}) != nil || version != want.version || kind != want.kind || len(doc.spec) == 0 || doc.spec[0] != '{' {
		return doc, 0, ErrInvalidResponse
	}
	if readObject(metadata, map[string]any{
		"namespace": &namespace, "name": &name, "uid": &doc.stamp.uid, "resourceVersion": &doc.stamp.revision,
		"generation": &doc.stamp.generation, "deletionTimestamp": &deletionTimestamp, "annotations": &doc.annotations,
	}) != nil || namespace != want.namespace || name != want.name ||
		!routeReferenceUID(doc.stamp.uid) || !validVersion(doc.stamp.revision) ||
		(want.kind != "Service" && doc.stamp.generation == 0) {
		return doc, 0, ErrInvalidResponse
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return doc, 0, ErrInvalidResponse
	}
	doc.stamp.deleting = deletionTimestamp != nil
	doc.stamp.digest = sha256.Sum256(canonical)
	return doc, len(raw), nil
}

func routeReferenceNotFound(raw []byte, want routeReferenceResource) bool {
	var kind, version, status, reason string
	var code int
	var details json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "status": &status, "reason": &reason, "code": &code, "details": &details,
	}) != nil || kind != "Status" || version != "v1" || status != "Failure" || reason != "NotFound" || code != http.StatusNotFound {
		return false
	}
	var resource, name, group string
	return readObject(details, map[string]any{"kind": &resource, "name": &name, "group": &group}) == nil &&
		resource == want.plural && name == want.name && group == want.group
}

func verifyRouteReference(b RouteReferenceBinding, route, gateway, class, service routeReferenceDocument) RouteReferenceState {
	if route.stamp.uid != b.HTTPRoute.UID || gateway.stamp.uid != b.Gateway.UID ||
		class.stamp.uid != b.GatewayClass.UID || service.stamp.uid != b.Service.UID ||
		route.stamp.deleting || gateway.stamp.deleting || class.stamp.deleting || service.stamp.deleting ||
		route.annotations[routeApplicationAnnotation] != b.Address.ApplicationID {
		return RouteReferenceMismatch
	}
	var classSpec struct{ ControllerName string }
	if json.Unmarshal(class.spec, &classSpec) != nil || classSpec.ControllerName == "" {
		return RouteReferenceUnavailable
	}
	if classSpec.ControllerName != b.ControllerName {
		return RouteReferenceMismatch
	}
	backend := verifyRouteService(service.spec, b.ServicePort)
	if backend != RouteReferenceConfirmed {
		return backend
	}
	gatewayState := verifyRouteGateway(gateway, b)
	routeState := verifyHTTPRoute(route, b)
	classState := verifyRouteClassStatus(class)
	if gatewayState == RouteReferenceMismatch || routeState == RouteReferenceMismatch || classState == RouteReferenceMismatch {
		return RouteReferenceMismatch
	}
	if gatewayState == RouteReferenceConfirmed && routeState == RouteReferenceConfirmed && classState == RouteReferenceConfirmed {
		return RouteReferenceConfirmed
	}
	return RouteReferenceUnavailable
}

func verifyRouteService(raw json.RawMessage, port uint16) RouteReferenceState {
	var spec struct {
		Type         string
		ExternalName string
		ExternalIPs  []string
		Ports        []struct {
			Port        uint16
			Protocol    string
			AppProtocol *string
		}
	}
	if json.Unmarshal(raw, &spec) != nil {
		return RouteReferenceUnavailable
	}
	if (spec.Type != "" && spec.Type != "ClusterIP") || spec.ExternalName != "" || len(spec.ExternalIPs) != 0 {
		return RouteReferenceMismatch
	}
	found := false
	for _, servicePort := range spec.Ports {
		if servicePort.Port == port {
			if found || (servicePort.Protocol != "" && servicePort.Protocol != "TCP") ||
				(servicePort.AppProtocol != nil && *servicePort.AppProtocol != "http") {
				return RouteReferenceMismatch
			}
			found = true
		}
	}
	if !found {
		return RouteReferenceMismatch
	}
	return RouteReferenceConfirmed
}

type routeReferenceRef struct {
	Group       *string
	Kind        *string
	Namespace   *string
	Name        string
	SectionName string
	Port        uint16
	Weight      *int32
	Filters     []json.RawMessage
}

func routeReferenceDefault(p *string, fallback string) string {
	if p == nil {
		return fallback
	}
	return *p
}

type routeReferenceParent struct {
	namespace, name, section string
	port                     uint16
}

func (ref routeReferenceRef) parent(namespace string) (routeReferenceParent, bool) {
	valid := routeReferenceDefault(ref.Group, routeGatewayGroup) == routeGatewayGroup &&
		routeReferenceDefault(ref.Kind, "Gateway") == "Gateway" && ref.Weight == nil && len(ref.Filters) == 0
	return routeReferenceParent{
		namespace: routeReferenceDefault(ref.Namespace, namespace), name: ref.Name, section: ref.SectionName, port: ref.Port,
	}, valid
}

func verifyHTTPRoute(doc routeReferenceDocument, b RouteReferenceBinding) RouteReferenceState {
	var spec struct {
		ParentRefs []routeReferenceRef
		Hostnames  []string
		Rules      []struct {
			BackendRefs []routeReferenceRef
			Matches     []json.RawMessage
			Filters     []json.RawMessage
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(doc.spec))
	// The installed profile has one explicit parent and one plain Service
	// rule. New route spec fields need explicit compatibility checks.
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil {
		return RouteReferenceUnavailable
	}
	if len(spec.ParentRefs) != 1 || len(spec.Hostnames) != 1 || spec.Hostnames[0] != b.Hostname || len(spec.Rules) != 1 {
		return RouteReferenceMismatch
	}
	parent, valid := spec.ParentRefs[0].parent(b.HTTPRoute.Namespace)
	if !valid || parent.namespace != b.Gateway.Namespace || parent.name != b.Gateway.Name ||
		parent.section != b.ListenerName || (parent.port != 0 && parent.port != 443) {
		return RouteReferenceMismatch
	}
	rule := spec.Rules[0]
	if len(rule.BackendRefs) != 1 || len(rule.Filters) != 0 || !routeReferenceCatchAll(rule.Matches) {
		return RouteReferenceMismatch
	}
	backend := rule.BackendRefs[0]
	if routeReferenceDefault(backend.Group, "") != "" || routeReferenceDefault(backend.Kind, "Service") != "Service" ||
		routeReferenceDefault(backend.Namespace, b.HTTPRoute.Namespace) != b.Service.Namespace ||
		backend.Name != b.Service.Name || backend.Port != b.ServicePort ||
		(backend.Weight != nil && *backend.Weight != 1) || backend.SectionName != "" || len(backend.Filters) != 0 {
		return RouteReferenceMismatch
	}
	var status struct {
		Parents []struct {
			ParentRef      routeReferenceRef
			ControllerName string
			Conditions     []routeReferenceCondition
		}
	}
	if json.Unmarshal(doc.status, &status) != nil {
		return RouteReferenceUnavailable
	}
	var matching []routeReferenceCondition
	found := false
	for _, entry := range status.Parents {
		parsed, valid := entry.ParentRef.parent(b.HTTPRoute.Namespace)
		if valid && parsed == parent && entry.ControllerName == b.ControllerName {
			if found {
				return RouteReferenceUnavailable
			}
			matching, found = entry.Conditions, true
		}
	}
	return checkRouteConditions(matching, doc.stamp.generation,
		routeConditionRequirement{kind: "Accepted", status: "True", rejected: []string{"NotAllowedByListeners", "NoMatchingListenerHostname", "UnsupportedValue"}},
		routeConditionRequirement{kind: "ResolvedRefs", status: "True", rejected: []string{"RefNotPermitted", "InvalidKind"}},
		routeConditionRequirement{kind: "Programmed", status: "True", optional: true},
	)
}

func routeReferenceCatchAll(matches []json.RawMessage) bool {
	if len(matches) == 0 {
		return true
	}
	if len(matches) != 1 {
		return false
	}
	var match struct {
		Path *struct{ Type, Value *string }
	}
	decoder := json.NewDecoder(bytes.NewReader(matches[0]))
	decoder.DisallowUnknownFields()
	return len(matches[0]) != 0 && matches[0][0] == '{' && decoder.Decode(&match) == nil &&
		(match.Path == nil || (routeReferenceDefault(match.Path.Type, "PathPrefix") == "PathPrefix" &&
			routeReferenceDefault(match.Path.Value, "/") == "/"))
}

type routeReferenceKind struct {
	Group *string
	Kind  string
}

func routeReferenceHTTPKind(kinds []routeReferenceKind) bool {
	return len(kinds) == 1 && kinds[0].Kind == "HTTPRoute" &&
		routeReferenceDefault(kinds[0].Group, routeGatewayGroup) == routeGatewayGroup
}

type routeReferenceNamespaces struct {
	From     *string
	Selector *json.RawMessage
}

type routeReferenceAllowed struct {
	Namespaces routeReferenceNamespaces
	Kinds      []routeReferenceKind
}

type routeReferenceListener struct {
	Name, Hostname, Protocol string
	Port                     uint16
	TLS                      json.RawMessage
	AllowedRoutes            routeReferenceAllowed
}

func verifyRouteGateway(doc routeReferenceDocument, b RouteReferenceBinding) RouteReferenceState {
	var spec struct {
		GatewayClassName string
		Listeners        []routeReferenceListener
		TLS              *json.RawMessage
		AllowedListeners *struct{ Namespaces routeReferenceNamespaces }
	}
	if json.Unmarshal(doc.spec, &spec) != nil {
		return RouteReferenceUnavailable
	}
	if spec.GatewayClassName != b.GatewayClass.Name || spec.TLS != nil ||
		(spec.AllowedListeners != nil && (routeReferenceDefault(spec.AllowedListeners.Namespaces.From, "None") != "None" ||
			spec.AllowedListeners.Namespaces.Selector != nil)) {
		return RouteReferenceMismatch
	}
	var selected *routeReferenceListener
	for index := range spec.Listeners {
		listener := &spec.Listeners[index]
		if listener.Name == b.ListenerName {
			if selected != nil {
				return RouteReferenceMismatch
			}
			selected = listener
			continue
		}
		if listener.Port == 443 && (listener.Hostname == b.Hostname || listener.Hostname == "" ||
			(strings.HasPrefix(listener.Hostname, "*.") && strings.HasSuffix(b.Hostname, listener.Hostname[1:]))) {
			return RouteReferenceMismatch
		}
	}
	if selected == nil || !selected.matches(b) {
		return RouteReferenceMismatch
	}
	var status struct {
		Conditions []routeReferenceCondition
		Listeners  []struct {
			Name           string
			AttachedRoutes int32
			Conditions     []routeReferenceCondition
			SupportedKinds []routeReferenceKind
		}
	}
	if json.Unmarshal(doc.status, &status) != nil {
		return RouteReferenceUnavailable
	}
	state := checkRouteConditions(status.Conditions, doc.stamp.generation,
		routeConditionRequirement{kind: "Accepted", status: "True", rejected: []string{"UnsupportedValue"}},
		routeConditionRequirement{kind: "Programmed", status: "True"},
		routeConditionRequirement{kind: "ResolvedRefs", status: "True", optional: true},
	)
	if state != RouteReferenceConfirmed {
		return state
	}
	found := false
	for _, listener := range status.Listeners {
		if listener.Name != b.ListenerName {
			continue
		}
		if found || !routeReferenceHTTPKind(listener.SupportedKinds) {
			return RouteReferenceUnavailable
		}
		found = true
		state = checkRouteConditions(listener.Conditions, doc.stamp.generation,
			routeConditionRequirement{kind: "Accepted", status: "True", rejected: []string{"UnsupportedProtocol"}},
			routeConditionRequirement{kind: "ResolvedRefs", status: "True", rejected: []string{"InvalidRouteKinds", "RefNotPermitted"}},
			routeConditionRequirement{kind: "Programmed", status: "True"},
			routeConditionRequirement{kind: "Conflicted", status: "False", optional: true},
			routeConditionRequirement{kind: "OverlappingTLSConfig", status: "False", optional: true},
		)
		if state == RouteReferenceConfirmed && listener.AttachedRoutes < 1 {
			state = RouteReferenceUnavailable
		}
	}
	if !found {
		return RouteReferenceUnavailable
	}
	return state
}

func (listener routeReferenceListener) matches(b RouteReferenceBinding) bool {
	var tls struct {
		Mode            *string
		CertificateRefs []routeReferenceRef
		Options         map[string]string
	}
	decoder := json.NewDecoder(bytes.NewReader(listener.TLS))
	decoder.DisallowUnknownFields()
	if listener.Protocol != "HTTPS" || listener.Port != 443 || listener.Hostname != b.Hostname ||
		routeReferenceDefault(listener.AllowedRoutes.Namespaces.From, "Same") != "Same" ||
		listener.AllowedRoutes.Namespaces.Selector != nil || !routeReferenceHTTPKind(listener.AllowedRoutes.Kinds) ||
		decoder.Decode(&tls) != nil || routeReferenceDefault(tls.Mode, "Terminate") != "Terminate" ||
		len(tls.CertificateRefs) != 1 || len(tls.Options) != 0 {
		return false
	}
	cert := tls.CertificateRefs[0]
	return routeReferenceDefault(cert.Group, "") == "" && routeReferenceDefault(cert.Kind, "Secret") == "Secret" &&
		routeReferenceDefault(cert.Namespace, b.Gateway.Namespace) == b.Gateway.Namespace &&
		cert.Name == b.TLSSecretName && cert.SectionName == "" && cert.Port == 0 && cert.Weight == nil && len(cert.Filters) == 0
}

func verifyRouteClassStatus(doc routeReferenceDocument) RouteReferenceState {
	var status struct{ Conditions []routeReferenceCondition }
	if json.Unmarshal(doc.status, &status) != nil {
		return RouteReferenceUnavailable
	}
	return checkRouteConditions(status.Conditions, doc.stamp.generation,
		routeConditionRequirement{kind: "Accepted", status: "True", rejected: []string{"UnsupportedValue"}},
	)
}

type routeReferenceCondition struct {
	Type, Status, Reason string
	ObservedGeneration   uint64
}

type routeConditionRequirement struct {
	kind, status string
	optional     bool
	rejected     []string
}

func checkRouteConditions(conditions []routeReferenceCondition, generation uint64, required ...routeConditionRequirement) RouteReferenceState {
	state := RouteReferenceConfirmed
	for _, requirement := range required {
		var found *routeReferenceCondition
		for index := range conditions {
			if conditions[index].Type == requirement.kind {
				if found != nil {
					return RouteReferenceUnavailable
				}
				found = &conditions[index]
			}
		}
		if found == nil {
			if !requirement.optional {
				state = RouteReferenceUnavailable
			}
			continue
		}
		if found.ObservedGeneration != generation || found.Reason == "" {
			state = RouteReferenceUnavailable
			continue
		}
		if found.Status != requirement.status {
			for _, reason := range requirement.rejected {
				if found.Status == "False" && found.Reason == reason {
					return RouteReferenceMismatch
				}
			}
			state = RouteReferenceUnavailable
		}
	}
	return state
}
