// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"fmt"
)

// ReadManagedHTTPSIssuerClass confirms the platform Envoy class and the exact
// installed cert-manager lifetime using only named Kubernetes GETs.
func (o *ManagedHTTPSObserver) ReadManagedHTTPSIssuerClass(ctx context.Context, requester RouteReferenceObject) (RouteReferenceObject, error) {
	if o == nil || ctx == nil || requester.Namespace != "prt-cert-manager" || requester.Name != "cert-manager" ||
		!routeReferenceUID(requester.UID) {
		return RouteReferenceObject{}, ErrInvalidConfig
	}
	token, err := readCredential(ctx, o.credentials)
	if err != nil {
		return RouteReferenceObject{}, err
	}
	class, err := o.read(ctx, token, managedHTTPSIdentity{
		resource: routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "GatewayClass", "gatewayclasses", "", "envoy"},
	})
	if err != nil {
		return RouteReferenceObject{}, err
	}
	type proxyReference struct{ Group, Kind, Name, Namespace string }
	var spec struct {
		ControllerName string
		ParametersRef  proxyReference
	}
	if len(class.owners) != 0 || class.stamp.generation == 0 ||
		class.labels["app.kubernetes.io/managed-by"] != "Helm" ||
		class.annotations["meta.helm.sh/release-name"] != "envoy" ||
		class.annotations["meta.helm.sh/release-namespace"] != "prt-envoy" ||
		json.Unmarshal(class.spec, &spec) != nil || spec.ControllerName != "gateway.envoyproxy.io/prt-envoy" ||
		spec.ParametersRef != (proxyReference{"gateway.envoyproxy.io", "EnvoyProxy", "default-merge", "prt-envoy"}) {
		return RouteReferenceObject{}, fmt.Errorf("%w: installed Envoy GatewayClass", ErrManagedHTTPSMismatch)
	}
	if err := managedHTTPSRouteState(verifyRouteClassStatus(class.routeReferenceDocument), "GatewayClass"); err != nil {
		return RouteReferenceObject{}, err
	}
	_, err = o.read(ctx, token, managedHTTPSIdentity{
		resource: routeReferenceResource{"", "v1", "ServiceAccount", "serviceaccounts", requester.Namespace, requester.Name},
		uid:      requester.UID,
	})
	if err != nil {
		return RouteReferenceObject{}, err
	}
	return RouteReferenceObject{Name: "envoy", UID: class.stamp.uid}, ctx.Err()
}
