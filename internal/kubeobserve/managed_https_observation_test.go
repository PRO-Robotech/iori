// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type httpsFixtureObject = map[string]any

type managedHTTPSFixture struct {
	route       *ManagedHTTPSRoute
	uids        ManagedHTTPSUIDs
	kube        map[string]httpsFixtureObject
	changedPath string
	lookup      netip.Addr
	statusCode  int
	oldLeaf     bool
	leaf, old   tls.Certificate
	roots       *x509.CertPool
}

func newManagedHTTPSFixture(t *testing.T) *managedHTTPSFixture {
	t.Helper()
	profile, target := managedHTTPSFixtureInputs()
	route, err := PlanManagedHTTPSRoute(profile, target)
	if err != nil {
		t.Fatal(err)
	}

	f := &managedHTTPSFixture{
		route: route, lookup: netip.MustParseAddr("10.96.2.7"), statusCode: http.StatusNoContent,
		uids: ManagedHTTPSUIDs{NetworkPolicy: routeReferenceTestUID(6), Service: routeReferenceTestUID(7), Certificate: routeReferenceTestUID(8),
			EnvoyProxy: routeReferenceTestUID(9), Gateway: routeReferenceTestUID(10), HTTPRoute: routeReferenceTestUID(11), Issuer: routeReferenceTestUID(12),
			httpRouteCreateID: routeReferenceTestUID(15)},
		kube: make(map[string]httpsFixtureObject),
	}
	f.roots, f.leaf, f.old = managedHTTPSLeaf(t, route.Hostname())
	manifests, err := route.Manifests()
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range manifests {
		ref := route.objects[i].resource
		if ref.kind == "HTTPRoute" {
			raw, err = route.HTTPRouteCreateManifest(f.uids.httpRouteCreateID)
			if err != nil {
				t.Fatal(err)
			}
		}
		var object httpsFixtureObject
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		meta := object["metadata"].(map[string]any)
		meta["uid"], meta["resourceVersion"], meta["generation"] = f.uids.byKind()[ref.kind], "33", 1
		f.kube[ref.path()] = object
	}
	add := func(ref managedHTTPSIdentity, spec, state httpsFixtureObject) httpsFixtureObject {
		t.Helper()
		resource := ref.resource
		obj := httpsFixtureObject{"kind": resource.kind, "apiVersion": resource.version,
			"metadata": httpsFixtureObject{"namespace": resource.namespace, "name": resource.name, "uid": ref.uid, "resourceVersion": "34", "generation": 1}}
		if spec != nil {
			obj["spec"] = spec
		}
		if state != nil {
			obj["status"] = state
		}
		f.kube[resource.path()] = obj
		return obj
	}
	namespace := target.Address.AccountID
	issuer := route.issuer(f.uids.Issuer)
	_, issuerName, signPath := route.Issuer()
	add(managedHTTPSIdentity{routeReferenceResource{"", "v1", "Namespace", "namespaces", "", namespace}, target.Deployment.NamespaceUID},
		httpsFixtureObject{}, httpsFixtureObject{"phase": "Active"})
	add(managedHTTPSIdentity{routeReferenceResource{"", "v1", "ServiceAccount", "serviceaccounts", namespace, target.Address.ApplicationID}, string(target.ServiceAccountUID)}, nil, nil)
	deployment := add(managedHTTPSIdentity{routeReferenceResource{"apps", "apps/v1", "Deployment", "deployments", namespace, target.Deployment.Name}, target.Deployment.UID},
		httpsFixtureObject{
			"selector": httpsFixtureObject{"matchLabels": target.Selector},
			"template": httpsFixtureObject{
				"metadata": httpsFixtureObject{"labels": target.Selector},
				"spec": httpsFixtureObject{
					"serviceAccountName": target.Address.ApplicationID,
					"containers": []httpsFixtureObject{{
						"name": "app", "ports": []httpsFixtureObject{{"containerPort": target.Port, "protocol": "TCP"}},
						"readinessProbe": httpsFixtureObject{"httpGet": httpsFixtureObject{"path": target.ProbePath, "port": target.Port, "scheme": "HTTP"}},
					}},
				},
			},
		}, nil)
	deployment["metadata"].(map[string]any)["annotations"] = map[string]string{
		WorkloadSlotNamespaceUIDAnnotation:      target.Deployment.NamespaceUID,
		WorkloadSlotServiceAccountUIDAnnotation: string(target.ServiceAccountUID),
	}
	add(route.gatewayClass(), httpsFixtureObject{"controllerName": profile.ControllerName},
		httpsFixtureObject{"conditions": []httpsFixtureObject{httpsCondition("Accepted", "Accepted")}})
	add(issuer, httpsFixtureObject{"vault": httpsFixtureObject{
		"server": profile.VaultOrigin, "path": signPath, "namespace": ManagedHTTPSVaultNamespace, "caBundle": []byte("public-bundle"),
		"auth": httpsFixtureObject{"kubernetes": httpsFixtureObject{
			"mountPath": profile.VaultAuthMount, "role": issuerName, "serviceAccountRef": httpsFixtureObject{"name": route.IssuerPlan().ServiceAccount},
		}},
	}}, httpsFixtureObject{"conditions": []httpsFixtureObject{httpsCondition("Ready", "VaultVerified")}})
	gateway := routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "Gateway", "gateways", namespace, route.name}
	conditions := []httpsFixtureObject{httpsCondition("Accepted", "Accepted"), httpsCondition("Programmed", "Programmed")}
	f.kube[gateway.path()]["status"] = httpsFixtureObject{
		"conditions": conditions,
		"listeners": []httpsFixtureObject{{
			"name": managedHTTPSListener, "attachedRoutes": 1,
			"supportedKinds": []httpsFixtureObject{{"group": routeGatewayGroup, "kind": "HTTPRoute"}},
			"conditions":     append(slicesCloneHTTPS(conditions), httpsCondition("ResolvedRefs", "ResolvedRefs")),
		}},
	}
	routeRef := routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "HTTPRoute", "httproutes", namespace, route.name}
	f.kube[routeRef.path()]["status"] = httpsFixtureObject{"parents": []httpsFixtureObject{{
		"parentRef":      httpsFixtureObject{"group": routeGatewayGroup, "kind": "Gateway", "name": route.name, "sectionName": managedHTTPSListener},
		"controllerName": profile.ControllerName,
		"conditions":     []httpsFixtureObject{httpsCondition("Accepted", "Accepted"), httpsCondition("ResolvedRefs", "ResolvedRefs")},
	}}}

	cert := routeReferenceResource{managedHTTPSCertGroup, managedHTTPSCertVersion, "Certificate", "certificates", namespace, route.certificateName()}
	f.kube[cert.path()]["status"] = httpsFixtureObject{
		"revision": 1, "notBefore": f.leaf.Leaf.NotBefore, "notAfter": f.leaf.Leaf.NotAfter,
		"conditions": []httpsFixtureObject{httpsCondition("Ready", "Ready")},
	}
	requestRef := route.certificateRequest(1)
	requestRef.uid = routeReferenceTestUID(13)
	csr := managedHTTPSCSR(t, managedHTTPSCSRTemplate(t, route.Hostname()), f.leaf.PrivateKey.(*ecdsa.PrivateKey))
	request := add(requestRef, managedHTTPSCSRSpec(route, csr), httpsFixtureObject{
		"certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.leaf.Leaf.Raw}),
		"conditions":  []httpsFixtureObject{httpsCondition("Approved", "cert-manager.io"), httpsCondition("Ready", "Issued")},
	})
	request["metadata"].(map[string]any)["annotations"] = map[string]string{
		"cert-manager.io/certificate-name": route.certificateName(), "cert-manager.io/certificate-revision": "1",
	}
	request["metadata"].(map[string]any)["ownerReferences"] = []managedHTTPSOwnerReference{
		{APIVersion: managedHTTPSCertVersion, Kind: "Certificate", Name: route.certificateName(), UID: f.uids.Certificate},
	}
	frontRef := route.envoyService()
	frontRef.uid = routeReferenceTestUID(14)
	front := add(frontRef, httpsFixtureObject{
		"type": "ClusterIP", "selector": route.envoySelector(), "clusterIP": f.lookup.String(), "clusterIPs": []string{f.lookup.String()},
		"ports": []httpsFixtureObject{{"port": 443, "targetPort": 10443, "protocol": "TCP"}},
	}, nil)
	front["metadata"].(map[string]any)["labels"] = route.envoySelector()
	front["metadata"].(map[string]any)["ownerReferences"] = []managedHTTPSOwnerReference{
		{APIVersion: routeGatewayVersion, Kind: "GatewayClass", Name: profile.GatewayClass.Name, UID: profile.GatewayClass.UID},
	}
	return f
}

func httpsCondition(kind, reason string) httpsFixtureObject {
	return httpsFixtureObject{"type": kind, "status": "True", "reason": reason, "observedGeneration": 1}
}

func slicesCloneHTTPS(values []httpsFixtureObject) []httpsFixtureObject {
	return append([]httpsFixtureObject(nil), values...)
}

func (f *managedHTTPSFixture) observe(t *testing.T) (ManagedHTTPSObservation, error) {
	t.Helper()
	return f.run(t, func(observer *ManagedHTTPSObserver) (ManagedHTTPSObservation, error) {
		return observer.Observe(t.Context(), f.route, f.uids)
	})
}

func (f *managedHTTPSFixture) run(t *testing.T, operation func(*ManagedHTTPSObserver) (ManagedHTTPSObservation, error)) (ManagedHTTPSObservation, error) {
	t.Helper()
	var mu sync.Mutex
	counts := map[string]int{}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" || r.URL.RawQuery != "" {
			t.Error("unexpected Kubernetes request")
			http.Error(w, "fixture request", http.StatusBadRequest)
			return
		}
		obj := f.kube[r.URL.Path]
		if obj == nil {
			t.Errorf("unexpected Kubernetes object %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		counts[r.URL.Path]++
		if r.URL.Path == f.changedPath && counts[r.URL.Path] > 1 {
			obj["metadata"].(map[string]any)["resourceVersion"] = "35"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(obj)
	}))
	defer api.Close()
	probe := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != f.route.Hostname() || r.URL.Path != f.route.target.ProbePath ||
			r.Header.Get("Authorization") != "" || r.TLS == nil || r.TLS.ServerName != f.route.Hostname() {
			t.Error("HTTPS probe did not use the exact DNS name and unauthenticated readiness request")
		}
		w.WriteHeader(f.statusCode)
	}))
	leaf := f.leaf
	if f.oldLeaf {
		leaf = f.old
	}
	probe.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	probe.StartTLS()
	defer probe.Close()
	roots := x509.NewCertPool()
	roots.AddCert(api.Certificate())
	observer, err := NewManagedHTTPSObserver(RouteReferenceReaderConfig{
		Origin: api.URL, RootCAs: roots, Credentials: func(context.Context) (string, error) { return "fixture-token", nil },
		Timeout: 2 * time.Second,
	}, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	observer.lookupIP = func(_ context.Context, network, hostname string) ([]netip.Addr, error) {
		if network != "ip" || hostname != f.route.Hostname() {
			t.Error("DNS lookup used a different name")
		}
		return []netip.Addr{f.lookup}, nil
	}
	observer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(f.lookup.String(), "443") {
			t.Error("dial did not pin the resolved Service address")
		}
		return (&net.Dialer{}).DialContext(ctx, network, probe.Listener.Addr().String())
	}
	return operation(observer)
}

func TestManagedHTTPSObservationRequiresCurrentRouteAndServingTLS(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*managedHTTPSFixture)
		want error
	}{
		{name: "exact live route"},
		{name: "stale controller", want: ErrManagedHTTPSPending, edit: func(f *managedHTTPSFixture) {
			for _, obj := range f.kube {
				if obj["kind"] == "HTTPRoute" {
					obj["metadata"].(map[string]any)["generation"] = 2
				}
			}
		}},
		{name: "changed object lifetime", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			for _, obj := range f.kube {
				if obj["kind"] == "Certificate" {
					obj["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(99)
				}
			}
		}},
		{name: "same route name and digest on foreign UID", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			f.routeObject("HTTPRoute")["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(98)
		}},
		{name: "same gateway name and digest on foreign UID", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			f.routeObject("Gateway")["metadata"].(map[string]any)["uid"] = routeReferenceTestUID(98)
		}},
		{name: "missing route generation", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			delete(f.routeObject("HTTPRoute")["metadata"].(map[string]any), "generation")
		}},
		{name: "binding missing on route", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			delete(f.routeObject("HTTPRoute")["metadata"].(map[string]any)["annotations"].(map[string]any), managedHTTPSAccessLogAnnotation)
		}},
		{name: "binding for stale route lifetime", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			annotations := f.routeObject("HTTPRoute")["metadata"].(map[string]any)["annotations"].(map[string]any)
			annotations[managedHTTPSAccessLogAnnotation] = f.route.accessLogBinding("HTTPRoute", routeReferenceTestUID(98))
		}},
		{name: "binding missing on gateway", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			delete(f.routeObject("Gateway")["metadata"].(map[string]any)["annotations"].(map[string]any), managedHTTPSAccessLogAnnotation)
		}},
		{name: "default access log on proxy", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			delete(f.routeObject("EnvoyProxy")["spec"].(map[string]any), "telemetry")
		}},
		{name: "wrong Envoy DNS address", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			f.lookup = netip.MustParseAddr("10.96.2.8")
		}},
		{name: "old valid certificate for exact host", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			f.oldLeaf = true
		}},
		{name: "readiness path fails", want: ErrManagedHTTPSPending, edit: func(f *managedHTTPSFixture) {
			f.statusCode = http.StatusServiceUnavailable
		}},
		{name: "changed certificate during probe", want: ErrManagedHTTPSPending, edit: func(f *managedHTTPSFixture) {
			f.changedPath = f.route.certificateRequest(1).resource.path()
		}},
		{name: "forged CSR requester", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			f.kube[f.route.certificateRequest(1).resource.path()]["spec"].(map[string]any)["username"] = "system:serviceaccount:tenant:application"
		}},
		{name: "issued leaf key differs from CSR", want: ErrManagedHTTPSMismatch, edit: func(f *managedHTTPSFixture) {
			request := f.kube[f.route.certificateRequest(1).resource.path()]
			request["status"].(map[string]any)["certificate"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.old.Leaf.Raw})
			f.oldLeaf = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newManagedHTTPSFixture(t)
			if test.edit != nil {
				test.edit(f)
			}
			observation, err := f.observe(t)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want != nil {
				if observation.Endpoint != "" || observation.AccessLogBinding != nil {
					t.Fatal("emitted an endpoint without current proof")
				}
				return
			}
			if observation.Endpoint != "https://"+f.route.Hostname()+f.route.target.ProbePath || observation.HTTPStatus != http.StatusNoContent ||
				observation.ServerCertificateSHA256 != sha256.Sum256(f.leaf.Leaf.Raw) ||
				observation.EnvoyService.Name != f.route.name || observation.EnvoyService.Namespace != "prt-envoy" ||
				observation.CompletedAt.Before(observation.StartedAt) || observation.AccessLogBinding != nil {
				t.Fatalf("unexpected observed endpoint: %+v", observation)
			}
		})
	}
}

func (f *managedHTTPSFixture) routeObject(kind string) httpsFixtureObject {
	for _, item := range f.route.objects {
		if item.resource.kind == kind {
			return f.kube[item.resource.path()]
		}
	}
	return nil
}

func TestManagedHTTPSReconcileDiscardsEndpointAfterAssignmentChanges(t *testing.T) {
	f := newManagedHTTPSFixture(t)
	drift := errors.New("assignment changed")
	checks := 0
	observation, err := f.run(t, func(observer *ManagedHTTPSObserver) (ManagedHTTPSObservation, error) {
		return observer.Reconcile(t.Context(), f.route, func(context.Context) error {
			checks++
			if checks == 3 {
				return drift
			}
			return nil
		}, func(ctx context.Context, route *ManagedHTTPSRoute, checkCurrent func(context.Context) error) (ManagedHTTPSUIDs, error) {
			if route != f.route || checks != 1 {
				t.Fatal("the current assignment must be checked before provisioning")
			}
			if err := checkCurrent(ctx); err != nil {
				return ManagedHTTPSUIDs{}, err
			}
			return f.uids, nil
		})
	})
	if checks != 3 || !errors.Is(err, drift) || observation.Endpoint != "" {
		t.Fatalf("changed assignment published a route: checks=%d observation=%+v error=%v", checks, observation, err)
	}
}

func managedHTTPSLeaf(t *testing.T, hostname string) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	create := func(template, issuer *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	caKey := makeKey()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(2 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	ca := create(caTemplate, caTemplate, &caKey.PublicKey, caKey)
	issue := func(serial int64) tls.Certificate {
		t.Helper()
		key := makeKey()
		leaf := create(&x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			DNSNames: []string{hostname}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			ca, &key.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, issue(2), issue(3)
}
