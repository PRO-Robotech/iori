// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type gatewayJSON struct{ runtime.JSONPb }

func (j gatewayJSON) NewEncoder(w io.Writer) runtime.Encoder {
	return runtime.EncoderFunc(func(v any) error {
		raw, err := j.Marshal(v)
		if err != nil {
			return err
		}
		_, err = w.Write(append(raw, '\n'))
		return err
	})
}

func (j gatewayJSON) Marshal(v any) ([]byte, error) {
	var argsEmpty bool
	switch msg := v.(type) {
	case *ioriv1.ValidateSpecReply:
		argsEmpty = hasEmptyArgs(msg.Spec)
	case *ioriv1.EnvironmentView:
		argsEmpty = hasEmptyArgs(msg.GetCurrent().GetSpec())
	case *ioriv1.SpecSnapshot:
		argsEmpty = hasEmptyArgs(msg.GetSpec())
	case *ioriv1.RevisionStatus:
		return marshalRevisionStatus(msg)
	case *ioriv1.ListAuditEventsResponse:
		if len(msg.GetAuditEvents()) > 0 {
			return protojson.Marshal(msg)
		}
		return (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(msg)
	case *ioriv1.ListApplicationsResponse, *ioriv1.ListEnvironmentsResponse, *ioriv1.ListSpecRevisionsResponse,
		*ioriv1.ListSecretsResponse, *ioriv1.ListConfigsResponse:
		return (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(v.(proto.Message))
	}
	raw, err := j.JSONPb.Marshal(v)
	if err != nil || !argsEmpty {
		return raw, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	if view, ok := v.(*ioriv1.EnvironmentView); ok && view.Current != nil {
		var current map[string]json.RawMessage
		if err := json.Unmarshal(root["current"], &current); err != nil {
			return nil, err
		}
		if err := restoreEmptyArgs(current); err != nil {
			return nil, err
		}
		root["current"], err = json.Marshal(current)
		if err != nil {
			return nil, err
		}
	} else if err := restoreEmptyArgs(root); err != nil {
		return nil, err
	}
	return json.Marshal(root)
}

func marshalRevisionStatus(view *ioriv1.RevisionStatus) ([]byte, error) {
	raw, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(view)
	if err != nil || view.GetState() != "spec_absent" {
		return raw, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	delete(fields, "latestServingObservations")
	return json.Marshal(fields)
}

func hasEmptyArgs(spec *ioriv1.ApplicationSpec) bool {
	for _, component := range spec.GetComponents() {
		if component.Args != nil && len(component.Args.Values) == 0 {
			return true
		}
	}
	return false
}

func restoreEmptyArgs(parent map[string]json.RawMessage) error {
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(parent["spec"], &shape); err != nil {
		return err
	}
	var components []map[string]json.RawMessage
	if err := json.Unmarshal(shape["components"], &components); err != nil {
		return err
	}
	for _, component := range components {
		if string(component["args"]) == "{}" {
			component["args"] = json.RawMessage(`{"values":[]}`)
		}
	}
	encoded, err := json.Marshal(components)
	if err != nil {
		return err
	}
	shape["components"] = encoded
	raw, err := json.Marshal(shape)
	if err != nil {
		return err
	}
	parent["spec"] = raw
	return nil
}

func gatewayError(_ context.Context, _ *runtime.ServeMux, _ runtime.Marshaler, w http.ResponseWriter, _ *http.Request, err error) {
	writeError(w, err)
}

func writeError(w http.ResponseWriter, err error) {
	if source := apierror.SourceOf(err); source != "" {
		if measured, ok := w.(*responseStatus); ok {
			measured.dependency = source
		}
	}
	classified := apierror.Exposed(err)
	if classified == nil {
		switch status.Code(err) {
		case codes.Unauthenticated:
			classified = apierror.Authentication()
		case codes.InvalidArgument:
			classified = wirejson.BadBody("", "FORMAT", "invalid request body")
		case codes.NotFound, codes.Unimplemented:
			classified = apierror.NotFound()
		case codes.Canceled, codes.DeadlineExceeded, codes.Unavailable:
			classified = apierror.Dependency()
		default:
			classified = apierror.Internal()
		}
	}
	st := status.Convert(classified)
	var reason string
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.Domain == apierror.Domain {
			reason = info.Reason
			break
		}
	}
	if reason == "AUTHN_REQUIRED" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="iori", error="invalid_token"`)
	}
	httpCode := runtime.HTTPStatusFromCode(st.Code())
	switch reason {
	case "PAYLOAD_TOO_LARGE":
		httpCode = http.StatusRequestEntityTooLarge
	case "UNSUPPORTED_MEDIA_TYPE":
		httpCode = http.StatusUnsupportedMediaType
	}
	w.Header().Set("Content-Type", "application/json")
	body := st.Proto()
	if reason == "RATE_LIMITED" && st.Code() == codes.ResourceExhausted {
		// The public JSON schema carries timing in the HTTP header. Private
		// gRPC keeps the RetryInfo detail intact.
		for _, detail := range st.Details() {
			if retry, ok := detail.(*errdetails.RetryInfo); ok && retry.RetryDelay != nil && retry.RetryDelay.CheckValid() == nil {
				wait := min(retry.RetryDelay.AsDuration(), apierror.MaxRetryDelay)
				if wait > 0 {
					w.Header().Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
					break
				}
			}
		}
		body.Details = slices.DeleteFunc(body.Details, func(detail *anypb.Any) bool { return detail.MessageIs(&errdetails.RetryInfo{}) })
	}
	w.WriteHeader(httpCode)
	if len(body.Details) == 0 {
		_ = json.NewEncoder(w).Encode(struct {
			Code    int32             `json:"code"`
			Message string            `json:"message"`
			Details []json.RawMessage `json:"details"`
		}{int32(st.Code()), st.Message(), []json.RawMessage{}})
		return
	}
	if raw, err := protojson.Marshal(body); err == nil {
		_, _ = w.Write(append(raw, '\n'))
	}
}
