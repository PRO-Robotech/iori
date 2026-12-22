// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/spec"
)

// HTTPRouteAbsent verifies absence at the recorded Kubernetes address. Any
// live UID at that address leaves the transition to the publisher that can
// verify its ownership. A Namespace disappearance needs its own exact GET.
func (o *ManagedHTTPSObserver) HTTPRouteAbsent(ctx context.Context, route RouteReferenceObject) (bool, error) {
	if ctx == nil || o == nil || o.api == nil || !spec.ValidComponentID(route.Namespace) || !route.valid(route.Namespace) {
		return false, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	token, err := readCredential(ctx, o.credentials)
	if err != nil {
		return false, err
	}
	ref := routeReferenceResource{routeGatewayGroup, routeGatewayVersion, "HTTPRoute", "httproutes", route.Namespace, route.Name}
	endpoint := o.origin
	endpoint.Path = ref.path()
	raw, status, err := readKubernetesJSONResponse(ctx, o.api, endpoint, token, maxRouteReferenceBytes, true)
	if err != nil {
		return false, err
	}
	if status == http.StatusOK {
		_, err := decodeManagedHTTPSResource(raw, managedHTTPSIdentity{resource: ref})
		if errors.Is(err, ErrManagedHTTPSPending) {
			return false, nil
		}
		return false, err
	}
	if routeReferenceNotFound(raw, ref) {
		return true, nil
	}
	namespace := routeReferenceResource{"", "v1", "Namespace", "namespaces", "", route.Namespace}
	if !routeReferenceNotFound(raw, namespace) {
		return false, ErrInvalidResponse
	}
	if _, err := o.read(ctx, token, managedHTTPSIdentity{resource: namespace}); err != nil {
		if errors.Is(err, errManagedHTTPSMissing) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}
