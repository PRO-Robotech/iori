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
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func cnpgNativeAuditCandidates(ctx context.Context, raw []byte, cut CNPGNativeAuditCut) ([][]byte, error) {
	create, qualify := cut.Query.Create, cut.Query.Qualification
	target, manager := qualify.Target, cnpgNativeQualificationAuditManager(qualify)
	var annotation string
	if create != (CNPGCreateAuditQuery{}) {
		target, manager = create.Target, cnpgCreateFieldManagerPrefix+create.CNPGAttemptID
		annotation = create.WebhookName + "/" + AuditAnnotationKeyForRequest(create.AdmissionUID)
	}
	namespacePath := cnpgNativeAuditNamespacePath(target.Namespace)
	targetPath := namespacePath + target.Resource
	type exchange struct{ id, uri string }
	pending := make(map[exchange]int)
	var events [][]byte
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
		options, err := url.ParseQuery(uri.RawQuery)
		_, annotated := header.annotations[annotation]
		targetRoute := path.Clean(uri.Path) == targetPath
		matched := (annotation != "" && annotated) || (qualify.AuditID != "" && header.id == qualify.AuditID) ||
			(annotation == "" || targetRoute) && slices.Contains(options["fieldManager"], manager)
		if err != nil && (matched || targetRoute) {
			return nil, dborderowner.ErrUnavailable
		}
		if !matched {
			continue
		}
		// A collision outside the enrolled CREATE collections makes the read
		// ambiguous. Its body may contain unrelated data, so return no records.
		resource, inNamespace := strings.CutPrefix(uri.Path, namespacePath)
		if uri.IsAbs() || uri.Host != "" || !inNamespace || !slices.Contains([]string{"clusters", "databases", "databaseroles"}, resource) ||
			header.verb != "create" {
			return nil, dborderowner.ErrUnavailable
		}
		key := exchange{header.id, header.uri}
		switch header.stage {
		case "RequestReceived":
			pending[key]++
		case "ResponseComplete":
			if !completeCNPGNativeAuditEvent(line, header, resource, cut) {
				return nil, dborderowner.ErrUnavailable
			}
			if pending[key] > 1 {
				pending[key]--
			} else {
				delete(pending, key)
			}
			events = append(events, line)
		case "Panic", "ResponseStarted":
			return nil, dborderowner.ErrUnavailable
		}
	}
	if len(pending) != 0 || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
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

type cnpgNativeAuditHeader struct {
	id, stage, uri, verb string
	annotations          map[string]string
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
		"requestURI": &header.uri, "verb": &header.verb, "annotations": &header.annotations}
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

func completeCNPGNativeAuditEvent(raw []byte, header cnpgNativeAuditHeader, resource string, cut CNPGNativeAuditCut) bool {
	if _, truncated := header.annotations["audit.k8s.io/truncated"]; truncated {
		return false
	}
	var bodyTypes struct {
		RequestObject  *cnpgNativeAuditBodyType `json:"requestObject"`
		ResponseObject *cnpgNativeAuditBodyType `json:"responseObject"`
	}
	if json.Unmarshal(raw, &bodyTypes) != nil || !bodyTypes.RequestObject.safe(resource, false) ||
		!bodyTypes.ResponseObject.safe(resource, true) {
		return false
	}
	event := jsonObject(raw)
	started, completed := auditTime(event["requestReceivedTimestamp"]), auditTime(event["stageTimestamp"])
	if started.Before(cut.CoveredFrom) || completed.Before(started) || completed.After(cut.CoveredThrough) {
		return false
	}
	request, response := event["requestObject"], event["responseObject"]
	status, _ := event["responseStatus"].(map[string]any)
	number, _ := status["code"].(json.Number)
	code, err := number.Int64()
	if err != nil || code < 100 || code > 599 {
		return false
	}
	switch event["level"] {
	case "Metadata":
		return request == nil && response == nil
	case "Request":
		return response == nil && cnpgNativeAuditBody(request, resource, false)
	case "RequestResponse":
		return (code != 201 || request != nil && response != nil) &&
			cnpgNativeAuditBody(request, resource, false) && cnpgNativeAuditBody(response, resource, true)
	default:
		return false
	}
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
