// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	managedHTTPSAccessLogSchema     = "iori.gateway.access.v1"
	managedHTTPSAccessLogBindingKey = "iori-observability-binding"
	managedHTTPSAccessLogAnnotation = managedHTTPSEnvoyGroup + "/" + managedHTTPSAccessLogBindingKey
	managedHTTPSAccessLogResources  = "xds.route_metadata.filter_metadata['envoy-gateway']['resources']"
	managedHTTPSAccessLogRoute      = managedHTTPSAccessLogResources + "[0]"
	managedHTTPSAccessLogDigest     = managedHTTPSAccessLogRoute + "['annotations']['" + managedHTTPSAccessLogBindingKey + "']"
)

// ManagedHTTPSAccessLogBinding is protected publication data from a verified
// traffic observation. The digest identifies one HTTPRoute lifetime, including
// across port changes. The generation and revision identify the observation;
// the raw log cannot identify an individual revision within that lifetime.
type ManagedHTTPSAccessLogBinding struct {
	Digest                                 string
	InstallationID, ClusterID, ComponentID string
	Address                                RouteReferenceAddress
	NamespaceUID, DeploymentUID            string
	Gateway, HTTPRoute                     RouteReferenceObject
	GatewayGeneration, HTTPRouteGeneration uint64
	Revision                               ManagedHTTPSRevision
}

// Envoy Gateway 1.10 copies only the gateway.envoyproxy.io/ annotations to
// route metadata and removes the prefix. Limit emission to the exact route
// and its digest-shaped binding, even if another route attaches to the listener.
func (p *ManagedHTTPSRoute) accessLog() map[string]any {
	match := "size(" + managedHTTPSAccessLogResources + ") == 1 && " +
		managedHTTPSAccessLogRoute + "['kind'] == 'HTTPRoute' && " +
		managedHTTPSAccessLogRoute + "['namespace'] == '" + p.target.Address.AccountID + "' && " +
		managedHTTPSAccessLogRoute + "['name'] == '" + p.name + "' && " +
		managedHTTPSAccessLogDigest + ".matches('^[0-9a-f]{64}$')"
	return map[string]any{"settings": []any{map[string]any{
		"type":    "Route",
		"matches": []string{match},
		"format": map[string]any{"type": "JSON", "json": map[string]string{
			"schema":               managedHTTPSAccessLogSchema,
			"route_resource_count": "%CEL(size(" + managedHTTPSAccessLogResources + "))%",
			"route_kind":           "%CEL(" + managedHTTPSAccessLogRoute + "['kind'])%",
			"route_namespace":      "%CEL(" + managedHTTPSAccessLogRoute + "['namespace'])%",
			"route_name":           "%CEL(" + managedHTTPSAccessLogRoute + "['name'])%",
			"route_binding":        "%CEL(" + managedHTTPSAccessLogDigest + ")%",
			"method":               "%CEL(request.method in ['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE'] ? request.method : 'OTHER')%",
			"status":               "%RESPONSE_CODE%",
			"duration_ms":          "%DURATION%",
			"bytes_received":       "%BYTES_RECEIVED%",
			"bytes_sent":           "%BYTES_SENT%",
		}},
		"sinks": []any{map[string]any{"type": "File", "file": map[string]any{"path": "/dev/stdout"}}},
	}}}
}

// A durable CREATE ID reserves the wire binding before Kubernetes assigns the
// HTTPRoute UID. Never mint it from a request, a live annotation or a Pod.
// The Gateway and EnvoyProxy have a separate owner marker independent of a web
// Deployment revision or incarnation.
func (p *ManagedHTTPSRoute) accessLogBinding(kind, createID string) string {
	address := p.target.Address
	parts := []string{managedHTTPSAccessLogSchema, p.profile.InstallationID, p.profile.ClusterID, address.AccountID,
		address.ProjectID, address.ApplicationID, address.EnvironmentID, p.target.ComponentID, p.target.Deployment.NamespaceUID, p.name}
	if kind == "HTTPRoute" {
		parts = append(parts, "HTTPRoute", p.target.Deployment.UID, createID)
	} else {
		parts = append(parts, "Gateway")
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(digest[:])
}
