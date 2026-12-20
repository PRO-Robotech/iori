// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func cnpgNativeAuditCandidates(ctx context.Context, raw []byte, cut CNPGNativeAuditCut) ([][]byte, error) {
	create, qualify := cut.Query.Create, cut.Query.Qualification
	selector := cnpgNativeAuditSelector{
		coveredFrom: cut.CoveredFrom, coveredThrough: cut.CoveredThrough,
	}
	if create == (CNPGCreateAuditQuery{}) {
		selector.namespace = qualify.Target.Namespace
		selector.auditID = qualify.AuditID
		selector.manager = cnpgNativeQualificationAuditManager(qualify)
		selector.windowFrom = qualify.StartedAt.Add(-cnpgAuditClockSkew)
		selector.windowThrough = qualify.FinishedAt.Add(cnpgAuditClockSkew)
	} else {
		selector.namespace = create.Target.Namespace
		selector.manager = cnpgCreateFieldManagerPrefix + create.CNPGAttemptID
		selector.managerResource = create.Target.Resource
		selector.annotation = create.WebhookName + "/" + AuditAnnotationKeyForRequest(create.AdmissionUID)
	}
	return selector.candidates(ctx, raw)
}

type cnpgNativeAuditSelector struct {
	namespace, auditID, manager, annotation string
	managerResource                         string
	coveredFrom, coveredThrough             time.Time
	windowFrom, windowThrough               time.Time
}

type cnpgNativeAuditExchange struct {
	received, completed []byte
	resource            string
	selected, invalid   bool
}

func (s cnpgNativeAuditSelector) candidates(ctx context.Context, raw []byte) ([][]byte, error) {
	namespacePath := cnpgNativeAuditNamespacePath(s.namespace)
	exchanges := make(map[string]*cnpgNativeAuditExchange)
	var completed []*cnpgNativeAuditExchange
	for len(raw) > 0 && ctx.Err() == nil {
		line, rest, complete := bytes.Cut(raw, []byte{'\n'})
		if !complete {
			return nil, dborderowner.ErrUnavailable
		}
		raw = rest
		header, ok := readCNPGNativeAuditHeader(line)
		if !ok {
			return nil, dborderowner.ErrUnavailable
		}
		uri, err := url.ParseRequestURI(header.uri)
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		resource, inNamespace := strings.CutPrefix(path.Clean(uri.Path), namespacePath)
		inScope := inNamespace && slices.Contains([]string{"clusters", "databases", "databaseroles"}, resource) && header.verb == "create"
		options, err := url.ParseQuery(uri.RawQuery)
		_, annotated := header.annotations[s.annotation]
		managerScope := inScope && (s.managerResource == "" || s.managerResource == resource)
		selected := (s.annotation != "" && annotated) || (s.auditID != "" && header.id == s.auditID) ||
			(managerScope && slices.Contains(options["fieldManager"], s.manager))
		if err != nil && (selected || managerScope) {
			return nil, dborderowner.ErrUnavailable
		}
		// Admission annotations can first appear at completion. Keep the stage
		// history by Audit-ID even when an earlier line did not match the query.
		exchange := exchanges[header.id]
		if exchange == nil {
			exchange = &cnpgNativeAuditExchange{}
			exchanges[header.id] = exchange
		}
		exchange.selected = exchange.selected || selected
		exchange.invalid = exchange.invalid || !inScope || uri.IsAbs() || uri.Host != "" || uri.Path != namespacePath+resource
		switch header.stage {
		case "RequestReceived":
			exchange.invalid = exchange.invalid || exchange.received != nil || exchange.completed != nil
			exchange.received = line
		case "ResponseComplete":
			exchange.invalid = exchange.invalid || exchange.received == nil || exchange.completed != nil
			if exchange.completed == nil {
				completed = append(completed, exchange)
			}
			exchange.completed, exchange.resource = line, resource
		case "Panic", "ResponseStarted":
			exchange.invalid = true
		}
	}
	for _, exchange := range exchanges {
		if exchange.selected && (exchange.invalid || exchange.completed == nil) {
			return nil, dborderowner.ErrUnavailable
		}
	}
	var events [][]byte
	for _, exchange := range completed {
		if !exchange.selected {
			continue
		}
		if ctx.Err() != nil {
			return nil, dborderowner.ErrUnavailable
		}
		started, finished := s.pairTimestamps(exchange)
		if started.IsZero() {
			return nil, dborderowner.ErrUnavailable
		}
		// A certified prefix can also contain earlier requests. A request is
		// outside the probe window only once its complete interval is known.
		if !s.windowFrom.IsZero() && (finished.Before(s.windowFrom) || started.After(s.windowThrough)) {
			continue
		}
		if started.Before(s.coveredFrom) || finished.After(s.coveredThrough) {
			return nil, dborderowner.ErrUnavailable
		}
		events = append(events, exchange.completed)
	}
	// Only scoped records leave the read, with the original JSON event bytes.
	for i, event := range events {
		events[i] = bytes.Clone(event)
	}
	if ctx.Err() != nil {
		for _, event := range events {
			clear(event)
		}
		return nil, dborderowner.ErrUnavailable
	}
	return events, nil
}

func (s cnpgNativeAuditSelector) pairTimestamps(exchange *cnpgNativeAuditExchange) (time.Time, time.Time) {
	received := jsonObject(exchange.received)
	completed := completeCNPGNativeAuditEvent(exchange.completed, exchange.resource)
	if received == nil || completed == nil || received["requestObject"] != nil || received["responseObject"] != nil || received["responseStatus"] != nil {
		return time.Time{}, time.Time{}
	}
	annotations, _ := received["annotations"].(map[string]any)
	if _, truncated := annotations["audit.k8s.io/truncated"]; truncated {
		return time.Time{}, time.Time{}
	}
	for _, key := range []string{"requestURI", "level", "user", "sourceIPs", "userAgent"} {
		if !reflect.DeepEqual(received[key], completed[key]) {
			return time.Time{}, time.Time{}
		}
	}
	// The impersonation filter and the request decoder run after RequestReceived.
	for _, key := range []string{"impersonatedUser", "authenticationMetadata"} {
		if received[key] != nil && !reflect.DeepEqual(received[key], completed[key]) {
			return time.Time{}, time.Time{}
		}
	}
	actor, _ := received["user"].(map[string]any)
	username, _ := actor["username"].(string)
	ref, _ := received["objectRef"].(map[string]any)
	finalRef, _ := completed["objectRef"].(map[string]any)
	group, version := cnpgGroup, cnpgVersion
	if exchange.resource == "secrets" && completed["level"] == "Metadata" {
		group, version = "", "v1"
	}
	actualGroup, _ := ref["apiGroup"].(string)
	if username == "" || ref["namespace"] != s.namespace || actualGroup != group || ref["apiVersion"] != version ||
		ref["resource"] != exchange.resource || !emptyString(ref["subresource"]) || !emptyString(finalRef["subresource"]) {
		return time.Time{}, time.Time{}
	}
	for _, key := range []string{"namespace", "apiGroup", "apiVersion", "resource"} {
		if ref[key] != finalRef[key] {
			return time.Time{}, time.Time{}
		}
	}
	for _, key := range []string{"name", "uid", "resourceVersion"} {
		if !emptyString(ref[key]) && !reflect.DeepEqual(ref[key], finalRef[key]) {
			return time.Time{}, time.Time{}
		}
	}
	started := auditTime(received["requestReceivedTimestamp"])
	finished := auditTime(completed["stageTimestamp"])
	if !started.Equal(auditTime(received["stageTimestamp"])) || !started.Equal(auditTime(completed["requestReceivedTimestamp"])) || finished.Before(started) {
		return time.Time{}, time.Time{}
	}
	return started, finished
}

type cnpgNativeAuditHeader struct {
	id, stage, uri, verb, level string
	annotations                 map[string]string
	bodies                      bool
}

// Discard unprojected values without decoding them into Go fields or copying
// bodies out of the bounded read buffer. Reject duplicate envelope keys.
type cnpgNativeAuditDiscard struct{}

func (*cnpgNativeAuditDiscard) UnmarshalJSON([]byte) error { return nil }

func readCNPGNativeAuditHeader(raw []byte) (cnpgNativeAuditHeader, bool) {
	var header cnpgNativeAuditHeader
	if len(raw) > maxReviewSize || !utf8.Valid(raw) {
		return header, false
	}
	reader := json.NewDecoder(bytes.NewReader(raw))
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return header, false
	}
	var version, kind string
	var discard cnpgNativeAuditDiscard
	fields := map[string]any{"apiVersion": &version, "kind": &kind, "stage": &header.stage, "auditID": &header.id,
		"requestURI": &header.uri, "verb": &header.verb, "level": &header.level, "annotations": &header.annotations}
	seen := make(map[string]struct{})
	for reader.More() {
		token, err := reader.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return header, false
		}
		if _, duplicate := seen[name]; duplicate {
			return header, false
		}
		seen[name] = struct{}{}
		header.bodies = header.bodies || name == "requestObject" || name == "responseObject"
		value := fields[name]
		if value == nil {
			value = &discard
		}
		if reader.Decode(value) != nil {
			return header, false
		}
	}
	if token, err := reader.Token(); err != nil || token != json.Delim('}') {
		return header, false
	}
	_, err := reader.Token()
	return header, err == io.EOF && version == "audit.k8s.io/v1" && kind == "Event" && header.id != "" &&
		slices.Contains([]string{"RequestReceived", "ResponseStarted", "ResponseComplete", "Panic"}, header.stage)
}

func completeCNPGNativeAuditEvent(raw []byte, resource string) map[string]any {
	var bodyTypes struct {
		RequestObject  *cnpgNativeAuditBodyType `json:"requestObject"`
		ResponseObject *cnpgNativeAuditBodyType `json:"responseObject"`
	}
	if json.Unmarshal(raw, &bodyTypes) != nil || !bodyTypes.RequestObject.safe(resource, false) ||
		!bodyTypes.ResponseObject.safe(resource, true) {
		return nil
	}
	event := jsonObject(raw)
	annotations, _ := event["annotations"].(map[string]any)
	if _, truncated := annotations["audit.k8s.io/truncated"]; truncated {
		return nil
	}
	request, response := event["requestObject"], event["responseObject"]
	status, _ := event["responseStatus"].(map[string]any)
	number, _ := status["code"].(json.Number)
	code, err := number.Int64()
	if err != nil || code < 100 || code > 599 {
		return nil
	}
	switch event["level"] {
	case "Metadata":
		if request == nil && response == nil {
			return event
		}
	case "Request":
		if response == nil && cnpgNativeAuditBody(request, resource, false) {
			return event
		}
	case "RequestResponse":
		if (code != 201 || request != nil && response != nil) && cnpgNativeAuditBody(request, resource, false) &&
			cnpgNativeAuditBody(response, resource, true) {
			return event
		}
	}
	return nil
}

type cnpgNativeAuditBodyType struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

func (b *cnpgNativeAuditBodyType) safe(resource string, allowStatus bool) bool {
	return b == nil || (b.APIVersion == cnpgGroup+"/"+cnpgVersion && cnpgResource(b.Kind) == resource) ||
		(allowStatus && b.APIVersion == "v1" && b.Kind == "Status")
}

func cnpgNativeAuditBody(value any, resource string, allowStatus bool) bool {
	if value == nil {
		return true
	}
	object, _ := value.(map[string]any)
	version, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	return (&cnpgNativeAuditBodyType{APIVersion: version, Kind: kind}).safe(resource, allowStatus)
}
