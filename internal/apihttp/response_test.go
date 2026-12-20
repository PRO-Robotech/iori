// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestGatewayJSONArgumentPresence(t *testing.T) {
	application := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "image-default"},
		{ComponentId: "explicit-empty", Args: &ioriv1.StringValues{}},
		{ComponentId: "explicit-values", Args: &ioriv1.StringValues{Values: []string{"first", ""}}},
	}}
	type projection struct {
		Revision             string `json:"revision"`
		NormalizationVersion string `json:"normalizationVersion"`
		Spec                 struct {
			Components []struct {
				Args *struct {
					Values []string `json:"values"`
				} `json:"args"`
			} `json:"components"`
		} `json:"spec"`
	}
	marshaler := &gatewayJSON{}
	for _, tc := range []struct {
		name    string
		message any
	}{
		{"validation", &ioriv1.ValidateSpecReply{NormalizationVersion: 1, Spec: application}},
		{"revision", &ioriv1.EnvironmentView{Current: &ioriv1.SpecSnapshot{Revision: 2, NormalizationVersion: 1, Spec: application}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := marshaler.Marshal(tc.message)
			if err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				projection
				Current *projection `json:"current"`
			}
			if err := json.Unmarshal(body, &envelope); err != nil {
				t.Fatal(err)
			}
			result := &envelope.projection
			if tc.name == "revision" {
				result = envelope.Current
				if result == nil || result.Revision != "2" {
					t.Fatalf("revision must be a decimal JSON string: %s", body)
				}
			}
			components := result.Spec.Components
			if result.NormalizationVersion != "1" || len(components) != 3 || components[0].Args != nil ||
				components[1].Args == nil || components[1].Args.Values == nil || len(components[1].Args.Values) != 0 ||
				components[2].Args == nil || len(components[2].Args.Values) != 2 ||
				components[2].Args.Values[0] != "first" || components[2].Args.Values[1] != "" {
				t.Fatalf("JSON must distinguish omitted, empty, and non-empty OCI arguments: %s", body)
			}
		})
	}
}

func TestHTTPErrorDoesNotExposeBackendStatus(t *testing.T) {
	const backend = "backend probe detail (SQLSTATE 53100)"
	foreign, err := status.New(codes.Internal, backend).WithDetails(&errdetails.ErrorInfo{
		Domain: apierror.Domain, Reason: "INTERNAL", Metadata: map[string]string{"private": backend},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, message, challenge string
		err                      error
		httpCode                 int
		code                     codes.Code
	}{
		{"foreign domain lookalike", "internal error", "", foreign.Err(), http.StatusInternalServerError, codes.Internal},
		{"bare authentication", "authentication failed", `Bearer realm="iori", error="invalid_token"`,
			status.Error(codes.Unauthenticated, backend), http.StatusUnauthorized, codes.Unauthenticated},
		{"wrapped classified error", "target not found", "", fmt.Errorf("%s: %w", backend, apierror.NotFound()),
			http.StatusNotFound, codes.NotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			writeError(recorder, tc.err)
			var decoded statuspb.Status
			if err := protojson.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != tc.httpCode || codes.Code(decoded.GetCode()) != tc.code || decoded.GetMessage() != tc.message ||
				len(decoded.GetDetails()) != 1 || recorder.Header().Get("WWW-Authenticate") != tc.challenge ||
				strings.Contains(recorder.Body.String(), "SQLSTATE") || strings.Contains(recorder.Body.String(), "backend probe detail") {
				t.Fatalf("HTTP %d, WWW-Authenticate %q, response %s", recorder.Code, recorder.Header().Get("WWW-Authenticate"), recorder.Body)
			}
		})
	}
}

type stepUpAuthority struct{ access.Authority }

func (stepUpAuthority) Authenticate(context.Context, string) (access.Actor, error) {
	return access.Actor{
		SubjectID: "user:step-up", ClientID: "iori-test", ExpiresAt: time.Now().Add(time.Minute),
	}, nil
}

func TestHTTPEdgeKeepsStepUpChallenge(t *testing.T) {
	handler := edge{
		authority: stepUpAuthority{}, ceremonyAvailable: true,
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("step up must happen before dispatch")
		}),
	}
	request := httptest.NewRequest(http.MethodGet, "/iori/v1/environments/ien-00000000000000001", nil)
	request.Header.Set("Authorization", "Bearer test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result statuspb.Status
	if err := protojson.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnauthorized || codes.Code(result.GetCode()) != codes.Unauthenticated ||
		result.GetMessage() != "authentication level is insufficient" || len(result.GetDetails()) != 0 ||
		!strings.Contains(response.Body.String(), `"details":[]`) ||
		response.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", acr_values="1"` {
		t.Fatalf("HTTP %d with headers %v and body %s", response.Code, response.Header(), response.Body)
	}
}

func TestGatewayEmptyArgsPreserveDatabaseOrderAndSuspension(t *testing.T) {
	spec := &ioriv1.ApplicationSpec{SchemaVersion: "2",
		Components:       []*ioriv1.ComponentSpec{{ComponentId: "worker", Kind: "worker", Suspended: true, Args: &ioriv1.StringValues{}}},
		DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "primary", Class: "postgres-small"}},
	}
	snapshot := &ioriv1.SpecSnapshot{Revision: 2, NormalizationVersion: 4, Spec: spec}
	for _, reply := range []proto.Message{&ioriv1.ValidateSpecReply{Valid: proto.Bool(true), Spec: spec, NormalizationVersion: 4}, snapshot, &ioriv1.EnvironmentView{Current: snapshot}} {
		raw, err := (&gatewayJSON{}).Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip := reply.ProtoReflect().New().Interface()
		if err := protojson.Unmarshal(raw, roundTrip); err != nil || !proto.Equal(reply, roundTrip) ||
			!strings.Contains(string(raw), `"values":[]`) {
			t.Fatalf("%T lost the order, stop flag or explicit empty arguments: %s (%v)", reply, raw, err)
		}
	}
}

func TestGatewaySuspensionEmitsZeroCountsAndEmptyLists(t *testing.T) {
	status := &ioriv1.RevisionStatus{State: "suspended", Result: "suspended", LastObservation: &ioriv1.UserObservation{
		Components: []*ioriv1.ComponentStatus{{Kind: "worker", State: "suspended", RequestedReplicas: proto.Int32(0), MatchingReadyReplicas: proto.Int32(0)}}}}
	raw, err := (&gatewayJSON{}).Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"readyComponents":[]`, `"observedImages":[]`, `"matchingReadyReplicas":0`, `"requestedReplicas":0`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("missing %s in %s", field, raw)
		}
	}
}
