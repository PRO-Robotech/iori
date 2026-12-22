// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

var (
	ErrManagedHTTPSMismatch = errors.New("managed HTTPS resource differs from its authorized route")
	ErrManagedHTTPSPending  = fmt.Errorf("%w: managed HTTPS route has not converged", ErrUnavailable)
	errManagedHTTPSMissing  = fmt.Errorf("%w: exact Kubernetes resource is absent", ErrManagedHTTPSPending)
)

// ManagedHTTPSUIDs contains UIDs from the controller's admitted creation
// receipts and the per-route PKI issuer provisioner. The observation path
// never learns these identities by adopting an object of the expected name.
type ManagedHTTPSUIDs struct {
	NetworkPolicy, Service, Certificate, EnvoyProxy, Gateway, HTTPRoute, Issuer string
	httpRouteCreateID                                                           string
}

func (u ManagedHTTPSUIDs) byKind() map[string]string {
	return map[string]string{
		"NetworkPolicy": u.NetworkPolicy, "Service": u.Service, "Certificate": u.Certificate,
		"EnvoyProxy": u.EnvoyProxy, "Gateway": u.Gateway, "HTTPRoute": u.HTTPRoute, "Issuer": u.Issuer,
	}
}

// ManagedHTTPSObservation reports one verified TLS exchange inside a stable
// envelope of Kubernetes reads. Traffic holds the optional, independently
// attested ready cohort checked against Kubernetes backends in that window.
// AccessLogBinding accompanies a verified traffic cohort for protected use.
type ManagedHTTPSObservation struct {
	Endpoint                string
	StartedAt, CompletedAt  time.Time
	CertificateNotAfter     time.Time
	HTTPStatus              int
	ServerCertificateSHA256 [sha256.Size]byte
	EnvoyService            RouteReferenceObject
	Traffic                 *ManagedHTTPSTrafficEvidence
	AccessLogBinding        *ManagedHTTPSAccessLogBinding
	accessLogProof          *managedHTTPSAccessLogProof
}

// ManagedHTTPSProvision ensures the route's admitted Kubernetes objects and
// the OpenBao role for its exact SAN. It resolves retries from durable
// creation receipts and calls checkCurrent immediately before any write.
// The returned UIDs come from those receipts.
type ManagedHTTPSProvision func(ctx context.Context, plan *ManagedHTTPSRoute, checkCurrent func(context.Context) error) (ManagedHTTPSUIDs, error)

// ManagedHTTPSObserver reads the routing and workload evidence at the pinned
// Kubernetes API origin. The HTTPS probe uses independent TLS trust.
type ManagedHTTPSObserver struct {
	origin      url.URL
	api         *http.Client
	credentials CredentialProvider
	roots       *x509.CertPool
	timeout     time.Duration
	lookupIP    func(context.Context, string, string) ([]netip.Addr, error)
	dial        func(context.Context, string, string) (net.Conn, error)
}

func NewManagedHTTPSObserver(kubernetes RouteReferenceReaderConfig, routeRoots *x509.CertPool) (*ManagedHTTPSObserver, error) {
	if routeRoots == nil || routeRoots.Equal(x509.NewCertPool()) {
		return nil, ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(kubernetes.Origin, kubernetes.RootCAs, kubernetes.Credentials, kubernetes.Timeout)
	if err != nil {
		return nil, err
	}
	return &ManagedHTTPSObserver{
		origin: origin, api: client, credentials: kubernetes.Credentials, timeout: kubernetes.Timeout, roots: routeRoots.Clone(),
		lookupIP: net.DefaultResolver.LookupNetIP, dial: (&net.Dialer{Timeout: kubernetes.Timeout}).DialContext,
	}, nil
}

func (o *ManagedHTTPSObserver) Close() error {
	if o != nil && o.api != nil {
		o.api.CloseIdleConnections()
	}
	return nil
}

// Reconcile lets the assignment controller provision and observe the route
// under one active target. checkAssignment must confirm the same installation,
// scope, generation, revision and component before and after the observation.
func (o *ManagedHTTPSObserver) Reconcile(ctx context.Context, plan *ManagedHTTPSRoute, checkAssignment func(context.Context) error,
	provision ManagedHTTPSProvision,
) (ManagedHTTPSObservation, error) {
	return o.reconcile(ctx, plan, checkAssignment, provision, nil)
}

// ReconcileWithTraffic also correlates the Service's live EndpointSlices and
// Pods with the accepted ordinary workload snapshot throughout the TLS probe.
func (o *ManagedHTTPSObserver) ReconcileWithTraffic(ctx context.Context, plan *ManagedHTTPSRoute,
	checkAssignment func(context.Context) error, provision ManagedHTTPSProvision, basis ManagedHTTPSTrafficBasis,
) (ManagedHTTPSObservation, error) {
	traffic, err := newManagedHTTPSTraffic(plan, basis)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	return o.reconcile(ctx, plan, checkAssignment, provision, traffic)
}

func (o *ManagedHTTPSObserver) reconcile(ctx context.Context, plan *ManagedHTTPSRoute,
	checkAssignment func(context.Context) error, provision ManagedHTTPSProvision, traffic *managedHTTPSTraffic,
) (ManagedHTTPSObservation, error) {
	if o == nil || plan == nil || checkAssignment == nil || provision == nil {
		return ManagedHTTPSObservation{}, ErrInvalidConfig
	}
	checkCurrent := func(ctx context.Context) error {
		if err := o.VerifyWorkload(ctx, plan); err != nil {
			return err
		}
		return checkAssignment(ctx)
	}
	if err := checkCurrent(ctx); err != nil {
		return ManagedHTTPSObservation{}, err
	}
	uids, err := provision(ctx, plan, checkCurrent)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	observation, err := o.observe(ctx, plan, uids, traffic)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	if err := checkAssignment(ctx); err != nil {
		return ManagedHTTPSObservation{}, err
	}
	if ctx.Err() != nil {
		return ManagedHTTPSObservation{}, unavailable(ctx)
	}
	if !time.Now().Before(observation.CertificateNotAfter) {
		return ManagedHTTPSObservation{}, fmt.Errorf("%w: serving certificate expired during observation", ErrManagedHTTPSPending)
	}
	return observation, nil
}

type managedHTTPSIdentity struct {
	resource routeReferenceResource
	uid      string
}

type managedHTTPSDocument struct {
	routeReferenceDocument
	labels          podLabels
	owners          []managedHTTPSOwnerReference
	ownerReferences []OwnerReference
	managedFields   json.RawMessage
}

// VerifyWorkload checks the pinned active Namespace, ServiceAccount and
// Deployment immediately before the authorized controller creates resources.
func (o *ManagedHTTPSObserver) VerifyWorkload(ctx context.Context, plan *ManagedHTTPSRoute) error {
	if o == nil || o.api == nil || plan == nil || len(plan.objects) == 0 {
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	credential, err := readCredential(ctx, o.credentials)
	if err != nil {
		return err
	}
	_, err = o.readWorkload(ctx, credential, plan)
	return err
}

// Observe verifies exact resource identities, the Envoy listener, current
// cert-manager issuance and the response over the actual HTTPS address. The
// second read wave must see identical resourceVersions throughout the probe.
func (o *ManagedHTTPSObserver) Observe(ctx context.Context, plan *ManagedHTTPSRoute, uids ManagedHTTPSUIDs) (ManagedHTTPSObservation, error) {
	return o.observe(ctx, plan, uids, nil)
}

func (o *ManagedHTTPSObserver) observe(parent context.Context, plan *ManagedHTTPSRoute, uids ManagedHTTPSUIDs,
	traffic *managedHTTPSTraffic,
) (ManagedHTTPSObservation, error) {
	if o == nil || o.api == nil || plan == nil || len(plan.objects) == 0 || !jwsv1.ValidJTI(uids.httpRouteCreateID) {
		return ManagedHTTPSObservation{}, ErrInvalidConfig
	}
	byKind := uids.byKind()
	seen := make(map[string]struct{}, len(byKind))
	for _, uid := range byKind {
		if _, duplicate := seen[uid]; !routeReferenceUID(uid) || duplicate {
			return ManagedHTTPSObservation{}, ErrInvalidConfig
		}
		seen[uid] = struct{}{}
	}
	ctx, cancel := context.WithTimeout(parent, o.timeout)
	defer cancel()
	credential, err := readCredential(ctx, o.credentials)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	stamps, deployment, err := o.readWorkloadAndDeployment(ctx, credential, plan)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	read := func(identity managedHTTPSIdentity) (managedHTTPSDocument, error) {
		doc, err := o.read(ctx, credential, identity)
		if err == nil {
			stamps[identity.resource] = doc.stamp
		}
		return doc, err
	}

	controller, err := read(plan.gatewayClass())
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	issuer, err := read(plan.issuer(uids.Issuer))
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	if err := plan.verifyIssuer(issuer); err != nil {
		return ManagedHTTPSObservation{}, err
	}
	docs := make(map[string]managedHTTPSDocument, len(plan.objects))
	for _, object := range plan.objects {
		kind := object.resource.kind
		doc, err := read(managedHTTPSIdentity{resource: object.resource, uid: byKind[kind]})
		if err != nil {
			return ManagedHTTPSObservation{}, err
		}
		if !plan.owns(kind, doc, uids.httpRouteCreateID) {
			return ManagedHTTPSObservation{}, fmt.Errorf("%w: %s ownership", ErrManagedHTTPSMismatch, kind)
		}
		docs[kind] = doc
	}
	if err := plan.verifyResources(docs, controller); err != nil {
		return ManagedHTTPSObservation{}, err
	}
	current, err := plan.certificateRevision(docs["Certificate"])
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	request, err := read(plan.certificateRequest(current.revision))
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	leaf, err := plan.verifyCertificateRequest(current, uids.Certificate, request)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	frontRef := plan.envoyService()
	front, err := read(frontRef)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	addresses, err := plan.verifyEnvoyService(front)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	var first, last managedHTTPSTrafficRead
	service := docs["Service"]
	if traffic != nil {
		first, err = traffic.read(ctx, o, credential, plan, deployment, service)
		if err != nil {
			return ManagedHTTPSObservation{}, err
		}
	}
	observation, err := o.probe(ctx, plan, leaf, addresses)
	if err != nil {
		return ManagedHTTPSObservation{}, err
	}
	if traffic != nil {
		last, err = traffic.read(ctx, o, credential, plan, deployment, service)
		if err != nil {
			return ManagedHTTPSObservation{}, err
		}
	}
	if err := o.confirmRouteStamps(ctx, credential, stamps); err != nil {
		return ManagedHTTPSObservation{}, err
	}
	if ctx.Err() != nil {
		return ManagedHTTPSObservation{}, unavailable(ctx)
	}
	if traffic != nil {
		cancel()
		if err := o.proveTrafficContinuity(parent, credential, plan, first, last); err != nil {
			return ManagedHTTPSObservation{}, err
		}
		observation.Traffic = &ManagedHTTPSTrafficEvidence{
			Revision: traffic.basis.Revision, ClusterID: traffic.basis.ClusterID,
			NamespaceUID: traffic.basis.NamespaceUID, DeploymentUID: traffic.basis.DeploymentUID,
			Service: RouteReferenceObject{Namespace: plan.target.Address.AccountID, Name: plan.backendName(), UID: service.stamp.uid},
			Port:    plan.target.Port, Backends: first.backends,
		}
		gateway, route := docs["Gateway"].stamp, docs["HTTPRoute"].stamp
		namespace := plan.target.Address.AccountID
		observation.AccessLogBinding = &ManagedHTTPSAccessLogBinding{
			Digest:         plan.accessLogBinding("HTTPRoute", uids.httpRouteCreateID),
			InstallationID: plan.profile.InstallationID, ClusterID: plan.profile.ClusterID, ComponentID: plan.target.ComponentID,
			Address: plan.target.Address, NamespaceUID: plan.target.Deployment.NamespaceUID, DeploymentUID: deployment.stamp.uid,
			Gateway:           RouteReferenceObject{Namespace: namespace, Name: plan.name, UID: gateway.uid},
			HTTPRoute:         RouteReferenceObject{Namespace: namespace, Name: plan.name, UID: route.uid},
			GatewayGeneration: gateway.generation, HTTPRouteGeneration: route.generation, Revision: traffic.basis.Revision,
		}
		observation.accessLogProof = &managedHTTPSAccessLogProof{
			observer: o, plan: plan, binding: *observation.AccessLogBinding,
			gateway: gateway, route: route, certificateNotAfter: observation.CertificateNotAfter,
		}
	}
	observation.EnvoyService = RouteReferenceObject{Namespace: frontRef.resource.namespace, Name: frontRef.resource.name, UID: front.stamp.uid}
	if !time.Now().Before(leaf.NotAfter) {
		return ManagedHTTPSObservation{}, fmt.Errorf("%w: serving certificate expired during observation", ErrManagedHTTPSPending)
	}
	return observation, nil
}

func (o *ManagedHTTPSObserver) confirmRouteStamps(ctx context.Context, credential string,
	stamps map[routeReferenceResource]routeReferenceStamp,
) error {
	for object, before := range stamps {
		after, err := o.read(ctx, credential, managedHTTPSIdentity{resource: object, uid: before.uid})
		if err != nil {
			return err
		}
		if before != after.stamp {
			return fmt.Errorf("%w: %s changed during verification", ErrManagedHTTPSPending, object.kind)
		}
	}
	return nil
}

func (o *ManagedHTTPSObserver) readWorkload(ctx context.Context, token string, p *ManagedHTTPSRoute) (map[routeReferenceResource]routeReferenceStamp, error) {
	stamps, _, err := o.readWorkloadAndDeployment(ctx, token, p)
	return stamps, err
}

func (o *ManagedHTTPSObserver) readWorkloadAndDeployment(ctx context.Context, token string,
	p *ManagedHTTPSRoute,
) (map[routeReferenceResource]routeReferenceStamp, managedHTTPSDocument, error) {
	ns := p.target.Address.AccountID
	d := p.target.Deployment
	namespace := managedHTTPSIdentity{routeReferenceResource{"", "v1", "Namespace", "namespaces", "", ns}, d.NamespaceUID}
	serviceAccount := managedHTTPSIdentity{routeReferenceResource{"", "v1", "ServiceAccount", "serviceaccounts", ns, p.target.Address.ApplicationID}, string(p.target.ServiceAccountUID)}
	deployment := managedHTTPSIdentity{routeReferenceResource{"apps", "apps/v1", "Deployment", "deployments", ns, d.Name}, d.UID}
	stamps := make(map[routeReferenceResource]routeReferenceStamp, 3)
	var workload managedHTTPSDocument
	for _, identity := range [...]managedHTTPSIdentity{namespace, serviceAccount, deployment} {
		doc, err := o.read(ctx, token, identity)
		if err != nil {
			return nil, managedHTTPSDocument{}, err
		}
		switch identity.resource.kind {
		case "Namespace":
			var state struct{ Phase string }
			if json.Unmarshal(doc.status, &state) != nil || state.Phase != "Active" {
				return nil, managedHTTPSDocument{}, fmt.Errorf("%w: Namespace phase", ErrManagedHTTPSMismatch)
			}
		case "Deployment":
			if !p.matchesDeployment(doc) {
				return nil, managedHTTPSDocument{}, fmt.Errorf("%w: Deployment selector, identity or web port", ErrManagedHTTPSMismatch)
			}
			workload = doc
		}
		stamps[identity.resource] = doc.stamp
	}
	return stamps, workload, nil
}

func (o *ManagedHTTPSObserver) read(ctx context.Context, token string, want managedHTTPSIdentity) (managedHTTPSDocument, error) {
	ref := want.resource
	endpoint := o.origin
	endpoint.Path = ref.path()
	raw, status, err := readKubernetesJSONResponse(ctx, o.api, endpoint, token, maxRouteReferenceBytes, true)
	if err != nil {
		return managedHTTPSDocument{}, fmt.Errorf("read managed HTTPS %s: %w", ref.kind, err)
	}
	if status == http.StatusNotFound {
		if !routeReferenceNotFound(raw, ref) {
			return managedHTTPSDocument{}, ErrInvalidResponse
		}
		return managedHTTPSDocument{}, fmt.Errorf("%w: %s", errManagedHTTPSMissing, ref.kind)
	}
	return decodeManagedHTTPSResource(raw, want)
}

func decodeManagedHTTPSResource(raw []byte, want managedHTTPSIdentity) (managedHTTPSDocument, error) {
	ref := want.resource
	var doc managedHTTPSDocument
	var kind, version, name, namespace string
	var metadata json.RawMessage
	var deleting *time.Time
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &doc.spec, "status": &doc.status,
	}) != nil || kind != ref.kind || version != ref.version || readObject(metadata, map[string]any{
		"name": &name, "namespace": &namespace, "uid": &doc.stamp.uid, "resourceVersion": &doc.stamp.revision,
		"generation": &doc.stamp.generation, "deletionTimestamp": &deleting,
		"annotations": &doc.annotations, "labels": &doc.labels, "ownerReferences": &doc.owners,
		"managedFields": &doc.managedFields,
	}) != nil || name != ref.name || namespace != ref.namespace ||
		!routeReferenceUID(doc.stamp.uid) || !validVersion(doc.stamp.revision) {
		return managedHTTPSDocument{}, fmt.Errorf("read managed HTTPS %s: %w", ref.kind, ErrInvalidResponse)
	}
	if want.uid != "" && doc.stamp.uid != want.uid {
		return managedHTTPSDocument{}, fmt.Errorf("%w: %s lifetime", ErrManagedHTTPSMismatch, ref.kind)
	}
	if deleting != nil {
		return managedHTTPSDocument{}, fmt.Errorf("%w: %s is terminating", ErrManagedHTTPSPending, ref.kind)
	}
	if ref.kind == "ReplicaSet" &&
		(readObject(metadata, map[string]any{"ownerReferences": &doc.ownerReferences}) != nil || !validOwnerReferences(doc.ownerReferences)) {
		return managedHTTPSDocument{}, ErrInvalidResponse
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return managedHTTPSDocument{}, ErrInvalidResponse
	}
	doc.stamp.digest = sha256.Sum256(canonical)
	return doc, nil
}

func (o *ManagedHTTPSObserver) probe(ctx context.Context, p *ManagedHTTPSRoute, leaf *x509.Certificate,
	serviceIPs []netip.Addr,
) (ManagedHTTPSObservation, error) {
	endpoint := url.URL{Scheme: "https", Host: p.hostname, Path: p.target.ProbePath}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != net.JoinHostPort(p.hostname, "443") {
				return nil, ErrManagedHTTPSMismatch
			}
			answers, err := o.lookupIP(ctx, "ip", p.hostname)
			if err != nil || len(answers) == 0 || len(answers) > 32 {
				return nil, ErrManagedHTTPSPending
			}
			for _, ip := range answers {
				if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
					(len(serviceIPs) != 0 && !slices.Contains(serviceIPs, ip.Unmap())) {
					return nil, ErrManagedHTTPSMismatch
				}
			}
			for _, ip := range answers {
				conn, err := o.dial(ctx, network, net.JoinHostPort(ip.String(), "443"))
				if err == nil {
					return conn, nil
				}
			}
			return nil, ErrManagedHTTPSPending
		},
		TLSClientConfig: &tls.Config{
			ServerName: p.hostname, RootCAs: o.roots, MinVersion: tls.VersionTLS12,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					!bytes.Equal(state.PeerCertificates[0].Raw, leaf.Raw) {
					return ErrManagedHTTPSMismatch
				}
				return nil
			},
		},
		TLSHandshakeTimeout: o.timeout, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return ManagedHTTPSObservation{}, ErrInvalidConfig
	}
	started := time.Now().UTC()
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrManagedHTTPSMismatch) {
			return ManagedHTTPSObservation{}, fmt.Errorf("%w: HTTPS DNS or serving certificate", ErrManagedHTTPSMismatch)
		}
		return ManagedHTTPSObservation{}, fmt.Errorf("%w: HTTPS connection", ErrManagedHTTPSPending)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ManagedHTTPSObservation{}, fmt.Errorf("%w: HTTPS probe returned %d", ErrManagedHTTPSPending, response.StatusCode)
	}
	return ManagedHTTPSObservation{
		Endpoint: endpoint.String(), StartedAt: started, CompletedAt: time.Now().UTC(),
		HTTPStatus: response.StatusCode, ServerCertificateSHA256: sha256.Sum256(leaf.Raw),
		CertificateNotAfter: leaf.NotAfter,
	}, nil
}
