// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import "net/http"

// Route holds the exact HTTP coordinates of an immutable KV v2 operation.
type Route struct {
	Method   string
	Path     string
	RawQuery string
}

// CanonicalRoute checks the endpoint and derives the route from the operation
// and target. The query selects the immutable physical version on direct reads.
func CanonicalRoute(request GrantRequest) (Route, error) {
	path, err := targetPath(request.Target)
	if err != nil || path != request.Path || request.Endpoint.Validate() != nil ||
		request.Operation == "" || request.Operation != operationForPurpose(request.Purpose) {
		return Route{}, ErrInvalid
	}
	verb, segment := http.MethodGet, "data"
	switch request.Operation {
	case OperationCASCreate:
		verb = http.MethodPost
	case OperationSubkeysRead:
		segment = "subkeys"
	}
	route := Route{Method: verb, Path: "/v1/" + request.Endpoint.KVMount + "/" + segment + "/" + path}
	if verb == http.MethodGet && request.Endpoint.AuthMode != "" {
		route.RawQuery = "version=1"
	}
	return route, nil
}

func operationForPurpose(purpose Purpose) Operation {
	switch purpose {
	case PurposeWrite:
		return OperationCASCreate
	case PurposeRecover, PurposeReference:
		return OperationSubkeysRead
	case PurposeRead:
		return OperationDataRead
	default:
		return ""
	}
}
