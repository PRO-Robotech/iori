// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/spec"
)

var (
	requestStartPattern = regexp.MustCompile(`^[1-9][0-9]{9}\.[0-9]{9}$`)
	timestampPattern    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|\+00:00)$`)
	bindingPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	statusPattern       = regexp.MustCompile(`^(0|[1-5][0-9]{2})$`)
	integerString       = regexp.MustCompile(`^[0-9]{1,19}$`)
	canonicalNumber     = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})$`)
)

var (
	methods       = [...]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "OTHER"}
	statusClasses = [...]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}
)

type routeKey struct {
	digest, gatewayNamespace, gatewayName, routeNamespace, routeName string
}

func (k routeKey) lookup(registry *observationregistry.Registry) (observationregistry.Route, bool) {
	return registry.LookupRoute(k.digest, k.gatewayNamespace, k.gatewayName, k.routeNamespace, k.routeName)
}

type incomingEvent struct {
	route      routeKey
	timestamp  time.Time
	instance   string
	method     string
	status     int64
	durationMS int64
	received   int64
	sent       int64
}

func parseEvent(line []byte) (incomingEvent, bool) {
	var event incomingEvent
	envelope, err := nativecreate.DecodeObject(line)
	if err != nil || len(envelope) != 5 {
		return event, false
	}
	timestamp, _ := envelope["timestamp"].(string)
	instance, _ := envelope["pod_uid"].(string)
	gatewayNS, _ := envelope["gateway_namespace"].(string)
	gatewayName, _ := envelope["gateway_name"].(string)
	record, _ := envelope["record"].(map[string]any)
	if len(record) != 12 || !timestampPattern.MatchString(timestamp) ||
		!spec.ValidComponentID(gatewayNS) || !spec.ValidComponentID(gatewayName) ||
		record["schema"] != "iori.gateway.access.v2" || record["route_kind"] != "HTTPRoute" ||
		decimal(record["route_resource_count"]) != "1" {
		return event, false
	}
	// Envoy buffers stdout. CRI records when the batch was written,
	// which can be seconds after several independent requests finished.
	logged, err := time.Parse(time.RFC3339Nano, timestamp)
	start, _ := record["request_start"].(string)
	if err != nil || !requestStartPattern.MatchString(start) {
		return event, false
	}
	seconds, err := strconv.ParseInt(start[:10], 10, 64)
	nanos, nanoErr := strconv.ParseInt(start[11:], 10, 64)
	when := time.Unix(seconds, nanos).UTC()
	if err != nil || nanoErr != nil || when.After(logged) {
		return event, false
	}
	uid, err := uuid.Parse(instance)
	if err != nil || uid == uuid.Nil || uid.String() != instance {
		return event, false
	}

	namespace, _ := record["route_namespace"].(string)
	name, _ := record["route_name"].(string)
	digest, _ := record["route_binding"].(string)
	method, _ := record["method"].(string)
	if !spec.ValidComponentID(namespace) || !spec.ValidComponentID(name) ||
		!bindingPattern.MatchString(digest) || !slices.Contains(methods[:], method) {
		return event, false
	}

	statusText := decimal(record["status"])
	duration, durationErr := strconv.ParseInt(decimal(record["duration_ms"]), 10, 64)
	received, receivedErr := strconv.ParseInt(decimal(record["bytes_received"]), 10, 64)
	sent, sentErr := strconv.ParseInt(decimal(record["bytes_sent"]), 10, 64)
	if !statusPattern.MatchString(statusText) || durationErr != nil || receivedErr != nil || sentErr != nil {
		return event, false
	}
	status, _ := strconv.ParseInt(statusText, 10, 64)
	return incomingEvent{
		route:     routeKey{digest, gatewayNS, gatewayName, namespace, name},
		timestamp: when, instance: instance, method: method, status: status,
		durationMS: duration, received: received, sent: sent,
	}, true
}

func decimal(value any) string {
	switch number := value.(type) {
	case json.Number:
		if canonicalNumber.MatchString(number.String()) {
			return number.String()
		}
	case string:
		if integerString.MatchString(number) {
			return number
		}
	}
	return ""
}

type scope struct {
	ClusterID     string `json:"cluster_id"`
	AccountID     string `json:"account_id"`
	ProjectID     string `json:"project_id"`
	ApplicationID string `json:"application_id"`
	EnvironmentID string `json:"environment_id"`
}

func scopeOf(route observationregistry.Route) scope {
	return scope{
		ClusterID: route.ClusterID, AccountID: route.Address.AccountID, ProjectID: route.Address.ProjectID,
		ApplicationID: route.Address.ApplicationID, EnvironmentID: route.Address.EnvironmentID,
	}
}

type logEntry struct {
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
	Source    string    `json:"source"`
	scope
	GatewayName string `json:"gateway_name"`
	RouteName   string `json:"route_name"`
	Binding     string `json:"route_binding"`
	Instance    string `json:"instance"`
	Method      string `json:"method"`
	Status      int64  `json:"status"`
	StatusClass string `json:"status_class"`
	DurationMS  int64  `json:"duration_ms"`
	Received    int64  `json:"bytes_received"`
	Sent        int64  `json:"bytes_sent"`
}

func (e incomingEvent) logEntry(route observationregistry.Route) logEntry {
	return logEntry{
		Message: "envoy gateway request", Timestamp: e.timestamp, Source: "envoy_access",
		scope: scopeOf(route), GatewayName: route.Gateway.Name, RouteName: route.HTTPRoute.Name, Binding: route.Digest,
		Instance: e.instance, Method: e.method, Status: e.status, StatusClass: statusClasses[e.status/100],
		DurationMS: e.durationMS, Received: e.received, Sent: e.sent,
	}
}
