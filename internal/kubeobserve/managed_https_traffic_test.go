// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

type managedTrafficFixture struct {
	*managedHTTPSFixture
	basis                 ManagedHTTPSTrafficBasis
	pod, slice            httpsFixtureObject
	endpoint, port        httpsFixtureObject
	podList, endpointList managedHTTPSTrafficCollection
	history, watch, drift bool
	podDrift              bool
	page                  bool
	probes                int
	checkAssignment       func(context.Context) error
}

func TestManagedHTTPSTrafficMatchesLiveReadyBackends(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*managedTrafficFixture)
		want error
	}{
		{name: "accepted cohort"},
		{name: "stale Pod version", want: ErrManagedHTTPSPending, edit: func(f *managedTrafficFixture) {
			f.basis.Pods[0].ResourceVersion = "187"
		}},
		{name: "wrong running container", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.basis.Pods[0].ContainerID = "containerd://replacement"
		}},
		{name: "stale ReplicaSet lifetime", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			for _, object := range f.kube {
				if object["kind"] == "ReplicaSet" {
					object["metadata"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(92)
				}
			}
		}},
		{name: "foreign endpoint IP", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.endpoint["addresses"] = []string{"10.244.5.91"}
		}},
		{name: "wrong targetRef Pod UID", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.endpoint["targetRef"].(httpsFixtureObject)["uid"] = routeReferenceTestUID(94)
		}},
		{name: "terminating", want: ErrManagedHTTPSPending, edit: func(f *managedTrafficFixture) {
			f.endpoint["conditions"].(httpsFixtureObject)["terminating"] = true
		}},
		{name: "wrong destination port", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.port["port"] = 9000
		}},
		{name: "missing destination", want: ErrManagedHTTPSPending, edit: func(f *managedTrafficFixture) {
			f.slice["endpoints"] = []httpsFixtureObject{}
		}},
		{name: "foreign Service owner", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.slice["metadata"].(httpsFixtureObject)["ownerReferences"].([]httpsFixtureObject)[0]["uid"] = routeReferenceTestUID(99)
		}},
		{name: "duplicate destination on second page", want: ErrManagedHTTPSMismatch, edit: func(f *managedTrafficFixture) {
			f.page = true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedTrafficFixture(t)
			if tc.edit != nil {
				tc.edit(f)
			}
			got, err := f.reconcile(t)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, wanted %v", err, tc.want)
			}
			if tc.want != nil {
				if got.Traffic != nil || got.Endpoint != "" || got.AccessLogBinding != nil || f.probes != 0 {
					t.Fatalf("probed HTTPS without a complete ready backend set: %+v", got)
				}
				return
			}
			if f.probes != 1 || got.Endpoint == "" || got.Traffic == nil || got.Traffic.Revision != f.basis.Revision ||
				got.Traffic.Service.UID != f.uids.Service || got.Traffic.Port != f.route.target.Port ||
				len(got.Traffic.Backends) != 1 || got.Traffic.Backends[0].Pod.UID != string(f.basis.Pods[0].UID) ||
				got.Traffic.Backends[0].ResourceVersion != f.basis.Pods[0].ResourceVersion ||
				len(got.Traffic.Backends[0].Addresses) != 1 || got.Traffic.Backends[0].Addresses[0] != netip.MustParseAddr("10.244.5.7") {
				t.Fatalf("unexpected HTTPS backend evidence: %+v", got.Traffic)
			}
			annotations := f.routeObject("HTTPRoute")["metadata"].(map[string]any)["annotations"].(map[string]any)
			want := ManagedHTTPSAccessLogBinding{
				Digest: annotations[managedHTTPSAccessLogAnnotation].(string), InstallationID: f.route.profile.InstallationID,
				Address: f.route.target.Address, ClusterID: f.basis.ClusterID, ComponentID: f.route.target.ComponentID,
				NamespaceUID: f.basis.NamespaceUID, DeploymentUID: f.basis.DeploymentUID,
				Gateway:           RouteReferenceObject{Namespace: f.route.target.Address.AccountID, Name: f.route.name, UID: f.uids.Gateway},
				HTTPRoute:         RouteReferenceObject{Namespace: f.route.target.Address.AccountID, Name: f.route.name, UID: f.uids.HTTPRoute},
				GatewayGeneration: 1, HTTPRouteGeneration: 1, Revision: f.basis.Revision,
			}
			if got.AccessLogBinding == nil || *got.AccessLogBinding != want {
				t.Fatalf("unexpected HTTPS log binding: %+v", got.AccessLogBinding)
			}
		})
	}
}

func TestManagedHTTPSTrafficRequiresContinuousBackends(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		watch, drift, podDrift bool
	}{
		{name: "stable history"},
		{name: "transient slice in exact LIST", drift: true},
		{name: "stable watch", watch: true},
		{name: "transient slice in watch", watch: true, drift: true},
		{name: "ready Pod changed resourceVersion during probe", podDrift: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedTrafficFixture(t)
			f.history, f.watch, f.drift = true, tc.watch, tc.drift
			f.podDrift = tc.podDrift
			got, err := f.reconcile(t)
			if f.probes != 1 {
				t.Fatalf("expected one TLS probe, got %d with %v", f.probes, err)
			}
			if tc.drift || tc.podDrift {
				if !errors.Is(err, ErrManagedHTTPSPending) || got.Endpoint != "" || got.Traffic != nil || got.AccessLogBinding != nil {
					t.Fatalf("ignored intervening backend change: %+v %v", got, err)
				}
			} else if err != nil || got.Traffic == nil {
				t.Fatalf("stable backends returned %+v %v", got, err)
			}
		})
	}
}

func TestManagedHTTPSAccessLogBindingIsDiscardedWhenAssignmentCloses(t *testing.T) {
	f := newManagedTrafficFixture(t)
	f.checkAssignment = func(context.Context) error {
		if f.probes != 0 {
			return context.Canceled
		}
		return nil
	}
	got, err := f.reconcile(t)
	if !errors.Is(err, context.Canceled) || f.probes != 1 || got.Endpoint != "" || got.AccessLogBinding != nil {
		t.Fatalf("closed assignment published route evidence after %d probes: %+v, %v", f.probes, got, err)
	}
}

func TestManagedHTTPSObservationPublicationRechecksExactRouteLifetimes(t *testing.T) {
	f := newManagedTrafficFixture(t)
	_, err := f.reconcileAndCheck(t, func(observer *ManagedHTTPSObserver, observed ManagedHTTPSObservation) {
		plan, err := PlanManagedHTTPSRoute(f.route.profile, f.route.target)
		if err != nil {
			t.Fatal(err)
		}
		var reads int
		var changeRoute map[string]any
		observer.api.Transport = managedHTTPSTestRoundTripper(func(req *http.Request) (*http.Response, error) {
			reads++
			resource := f.kube[req.URL.Path]
			if resource == nil || req.Method != http.MethodGet || (resource["kind"] != "Gateway" && resource["kind"] != "HTTPRoute") {
				t.Fatalf("unexpected observation recheck: %s %s", req.Method, req.URL.Path)
			}
			if changeRoute != nil && resource["kind"] == "HTTPRoute" {
				resource = maps.Clone(resource)
				metadata := maps.Clone(resource["metadata"].(map[string]any))
				maps.Copy(metadata, changeRoute)
				resource["metadata"] = metadata
			}
			raw, err := json.Marshal(resource)
			if err != nil {
				t.Fatal(err)
			}
			return managedTrafficResponse(raw), nil
		})
		if err := observer.VerifyAccessLogBinding(t.Context(), plan, observed); err != nil || reads != 2 {
			t.Fatalf("same verified observation = %v, reads %d", err, reads)
		}
		forged := observed
		binding := *observed.AccessLogBinding
		binding.Revision.Revision++
		forged.AccessLogBinding = &binding
		if err := observer.VerifyAccessLogBinding(t.Context(), plan, forged); !errors.Is(err, ErrManagedHTTPSMismatch) || reads != 2 {
			t.Fatalf("substituted observation = %v, reads %d", err, reads)
		}
		unverified := ManagedHTTPSObservation{AccessLogBinding: observed.AccessLogBinding}
		if err := observer.VerifyAccessLogBinding(t.Context(), plan, unverified); !errors.Is(err, ErrManagedHTTPSMismatch) || reads != 2 {
			t.Fatalf("observation without traffic proof = %v, reads %d", err, reads)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := observer.VerifyAccessLogBinding(ctx, plan, observed); !errors.Is(err, context.Canceled) || reads != 2 {
			t.Fatalf("canceled observation = %v, reads %d", err, reads)
		}
		changeRoute = map[string]any{"resourceVersion": "new-route-version"}
		if err := observer.VerifyAccessLogBinding(t.Context(), plan, observed); !errors.Is(err, ErrManagedHTTPSPending) || reads != 4 {
			t.Fatalf("different live HTTPRoute version = %v, reads %d", err, reads)
		}
		changeRoute = map[string]any{"uid": routeReferenceTestUID(999)}
		if err := observer.VerifyAccessLogBinding(t.Context(), plan, observed); !errors.Is(err, ErrManagedHTTPSMismatch) || reads != 6 {
			t.Fatalf("different live HTTPRoute UID = %v, reads %d", err, reads)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newManagedTrafficFixture(t *testing.T) *managedTrafficFixture {
	t.Helper()
	f := &managedTrafficFixture{managedHTTPSFixture: newManagedHTTPSFixture(t)}
	target := f.route.target
	ns := target.Address.AccountID
	f.podList, f.endpointList = managedHTTPSCollections(f.route)
	annotations := map[string]string{launchadmission.GenerationAnnotation: "1", launchadmission.RevisionAnnotation: "2"}
	f.basis = ManagedHTTPSTrafficBasis{
		Revision:  ManagedHTTPSRevision{Generation: 1, Revision: 2, TargetsDigest: "sha256:" + strings.Repeat("a", 64)},
		ClusterID: target.Deployment.ClusterID, NamespaceUID: target.Deployment.NamespaceUID, DeploymentUID: target.Deployment.UID,
		Pods: []ManagedHTTPSReadyPod{{UID: UID(routeReferenceTestUID(62)), ResourceVersion: "195", ContainerID: "containerd://app"}},
	}
	d := routeReferenceResource{"apps", "apps/v1", "Deployment", "deployments", ns, target.Deployment.Name}
	status := httpsFixtureObject{"observedGeneration": 1, "replicas": 1, "readyReplicas": 1, "updatedReplicas": 1}
	f.kube[d.path()]["status"] = status
	deployment := f.kube[d.path()]["spec"].(httpsFixtureObject)
	deployment["replicas"] = 1
	template := deployment["template"].(httpsFixtureObject)
	template["metadata"].(httpsFixtureObject)["annotations"] = annotations
	template["spec"].(httpsFixtureObject)["containers"].([]httpsFixtureObject)[0]["image"] = "registry.fixture.test/app@sha256:" + strings.Repeat("d", 64)
	labels := maps.Clone(target.Selector)
	labels[podTemplateHashLabel] = "hash-1"
	replicaSet := routeReferenceResource{"apps", "apps/v1", "ReplicaSet", "replicasets", ns, "replica-set-1"}
	owner := func(version, kind, name, uid string) []httpsFixtureObject {
		return []httpsFixtureObject{{"apiVersion": version, "kind": kind, "name": name, "uid": uid, "controller": true}}
	}
	replicaSetUID := routeReferenceTestUID(61)
	f.kube[replicaSet.path()] = httpsFixtureObject{"kind": replicaSet.kind, "apiVersion": replicaSet.version, "status": status,
		"metadata": httpsFixtureObject{"generation": 1, "name": replicaSet.name, "namespace": ns, "uid": replicaSetUID,
			"resourceVersion": "197", "labels": labels, "ownerReferences": owner("apps/v1", "Deployment", target.Deployment.Name, target.Deployment.UID)},
		"spec": httpsFixtureObject{"replicas": 1, "selector": httpsFixtureObject{"matchLabels": labels},
			"template": httpsFixtureObject{"metadata": httpsFixtureObject{"labels": labels, "annotations": annotations}, "spec": template["spec"]}},
	}
	const pod, node, ip = "ready-1", "node-1", "10.244.5.7"
	f.pod = httpsFixtureObject{
		"metadata": httpsFixtureObject{"namespace": ns, "name": pod, "uid": f.basis.Pods[0].UID,
			"resourceVersion": "195", "labels": labels, "annotations": annotations,
			"ownerReferences": owner("apps/v1", "ReplicaSet", replicaSet.name, replicaSetUID)},
		"spec": httpsFixtureObject{"nodeName": node, "serviceAccountName": target.Address.ApplicationID},
		"status": httpsFixtureObject{"phase": "Running", "podIP": ip, "podIPs": []httpsFixtureObject{{"ip": ip}},
			"conditions": []httpsFixtureObject{{"type": "Ready", "status": "True"}},
			"containerStatuses": []httpsFixtureObject{{"name": "app", "ready": true, "restartCount": 0,
				"containerID": f.basis.Pods[0].ContainerID, "state": httpsFixtureObject{"running": httpsFixtureObject{"startedAt": "2026-12-18T11:00:00Z"}}}},
		},
	}
	serviceRef := routeReferenceResource{"", "v1", "Service", "services", ns, f.route.backendName()}
	service := f.kube[serviceRef.path()]["spec"].(httpsFixtureObject)
	service["clusterIP"], service["clusterIPs"], service["ipFamilies"] = "10.96.5.7", []string{"10.96.5.7"}, []string{"IPv4"}
	f.port = httpsFixtureObject{"name": "http", "protocol": "TCP", "port": target.Port}
	f.endpoint = httpsFixtureObject{"addresses": []string{ip}, "nodeName": node,
		"conditions": httpsFixtureObject{"ready": true, "serving": true, "terminating": false},
		"targetRef":  httpsFixtureObject{"kind": "Pod", "namespace": ns, "name": pod, "uid": f.basis.Pods[0].UID},
	}
	f.slice = httpsFixtureObject{"addressType": "IPv4", "ports": []httpsFixtureObject{f.port}, "endpoints": []httpsFixtureObject{f.endpoint},
		"metadata": httpsFixtureObject{"namespace": ns, "name": "slice-1", "resourceVersion": "198", "uid": routeReferenceTestUID(64),
			"ownerReferences": owner("v1", "Service", f.route.backendName(), f.uids.Service),
			"labels":          map[string]string{managedHTTPSServiceNameLabel: f.route.backendName(), managedHTTPSEndpointOwnerLabel: managedHTTPSEndpointController}},
	}
	f.checkAssignment = func(context.Context) error { return nil }
	return f
}

type managedHTTPSTestRoundTripper func(*http.Request) (*http.Response, error)

func (fn managedHTTPSTestRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func (f *managedTrafficFixture) reconcile(t *testing.T) (ManagedHTTPSObservation, error) {
	t.Helper()
	return f.reconcileAndCheck(t, nil)
}

func (f *managedTrafficFixture) reconcileAndCheck(t *testing.T, check func(*ManagedHTTPSObserver, ManagedHTTPSObservation)) (ManagedHTTPSObservation, error) {
	t.Helper()
	return f.run(t, func(observer *ManagedHTTPSObserver) (ManagedHTTPSObservation, error) {
		dial, transport := observer.dial, observer.api.Transport
		observer.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			f.probes++
			return dial(ctx, network, address)
		}
		observer.api.Transport = managedHTTPSTestRoundTripper(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case f.podList.path:
				return f.list(t, req, f.podList, f.pod)
			case f.endpointList.path:
				return f.list(t, req, f.endpointList, f.slice)
			default:
				return transport.RoundTrip(req)
			}
		})
		observed, err := observer.ReconcileWithTraffic(t.Context(), f.route, f.checkAssignment,
			func(ctx context.Context, _ *ManagedHTTPSRoute, check func(context.Context) error) (ManagedHTTPSUIDs, error) {
				return f.uids, check(ctx)
			}, f.basis)
		if err == nil && check != nil {
			check(observer, observed)
		}
		return observed, err
	})
}

func (f *managedTrafficFixture) list(t *testing.T, req *http.Request, collection managedHTTPSTrafficCollection,
	obj httpsFixtureObject,
) (*http.Response, error) {
	t.Helper()
	q := req.URL.Query()
	if req.Header.Get("Authorization") != "Bearer fixture-token" || req.Method != "GET" {
		t.Error("collection read lacked the pinned Kubernetes credential")
	}
	if q.Get("watch") == "true" {
		if !f.watch || q.Get("resourceVersion") != "200" || q.Get("labelSelector") != "" ||
			req.Header.Get("Accept") != podMetadataWatchAccept {
			t.Error("expected exact-start namespace metadata watch")
		}
		var data strings.Builder
		if f.drift {
			fmt.Fprintf(&data, `{"type":"ADDED","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"transient-endpoint","namespace":%q,"uid":%q,"resourceVersion":"201","labels":{%q:%q}}}}`+"\n",
				collection.namespace, routeReferenceTestUID(65), managedHTTPSServiceNameLabel, f.route.backendName())
		}
		data.WriteString(`{"type":"BOOKMARK","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"resourceVersion":"220"}}}` + "\n")
		return managedTrafficResponse([]byte(data.String())), nil
	}
	selector, _ := equalitySelector(collection.labels)
	if q.Get("labelSelector") != selector || q.Get("limit") == "" {
		t.Error("collection read lost its selector or pagination limit")
	}
	version, next := "200", ""
	items := []httpsFixtureObject{obj}
	endpoints := collection.kind == "EndpointSliceList"
	if !endpoints && f.podDrift && f.probes != 0 {
		other := maps.Clone(obj)
		metadata := maps.Clone(obj["metadata"].(httpsFixtureObject))
		metadata["resourceVersion"] = "201"
		other["metadata"] = metadata
		items, version = []httpsFixtureObject{other}, "202"
	}
	if endpoints && f.history && f.probes != 0 {
		version = "202"
		if f.watch {
			version = "220"
		}
	}
	if exact := q.Get("resourceVersion"); exact != "" {
		if q.Get("resourceVersionMatch") != "Exact" {
			t.Error("intervening revision read was not exact")
		}
		version = exact
	}
	if endpoints && (f.drift && version == "201" || f.page && q.Get("continue") != "") {
		other := maps.Clone(obj)
		metadata := maps.Clone(obj["metadata"].(httpsFixtureObject))
		metadata["name"], metadata["uid"] = "slice-extra", routeReferenceTestUID(65)
		other["metadata"] = metadata
		if f.page {
			items = []httpsFixtureObject{other}
		} else {
			items = append(items, other)
		}
	} else if endpoints && f.page {
		next = "second-page"
	}
	payload, err := json.Marshal(httpsFixtureObject{"apiVersion": collection.version, "kind": collection.kind,
		"metadata": httpsFixtureObject{"resourceVersion": version, "continue": next}, "items": items})
	if err != nil {
		return nil, err
	}
	return managedTrafficResponse(payload), nil
}

func managedTrafficResponse(body []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}
