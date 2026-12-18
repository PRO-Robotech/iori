// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apierror

import (
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestRateLimitDelayAcceptsIoriRateLimited(t *testing.T) {
	for _, delay := range []time.Duration{time.Nanosecond, 1500 * time.Millisecond, MaxRetryDelay, MaxRetryDelay + time.Second} {
		failure := status.Convert(RateLimited(delay))
		if got, want := RateLimitDelay(failure), min(delay, MaxRetryDelay); got != want {
			t.Errorf("RateLimitDelay for %s = %s, want %s", delay, got, want)
		}
	}
	wire := status.Convert(RateLimited(time.Second)).Proto()
	wire.Message = "arbitrary message"
	wire.Details[0], wire.Details[1] = wire.Details[1], wire.Details[0]
	if got := RateLimitDelay(status.FromProto(wire)); got != time.Second {
		t.Errorf("RateLimitDelay with reordered details and arbitrary message = %s, want 1s", got)
	}
}

func TestRateLimitDelayRejectsInvalidStatus(t *testing.T) {
	if got := RateLimitDelay(nil); got != 0 {
		t.Errorf("RateLimitDelay(nil) = %s, want 0", got)
	}
	info := &errdetails.ErrorInfo{Domain: Domain, Reason: "RATE_LIMITED",
		Metadata: map[string]string{"retryable": "true", "nextAction": "retry_same_request"}}
	retry := &errdetails.RetryInfo{RetryDelay: durationpb.New(time.Second)}
	tests := []struct {
		name    string
		details []protoadapt.MessageV1
	}{
		{name: "message only"},
		{name: "missing RetryInfo", details: []protoadapt.MessageV1{info}},
		{name: "missing ErrorInfo", details: []protoadapt.MessageV1{retry}},
		{name: "extra detail", details: []protoadapt.MessageV1{info, retry, &errdetails.Help{}}},
		{name: "duplicate ErrorInfo", details: []protoadapt.MessageV1{info, info}},
		{name: "duplicate RetryInfo", details: []protoadapt.MessageV1{retry, retry}},
		{name: "foreign domain", details: []protoadapt.MessageV1{
			&errdetails.ErrorInfo{Domain: "foreign.example", Reason: info.Reason, Metadata: info.Metadata}, retry}},
		{name: "hard limit", details: []protoadapt.MessageV1{
			&errdetails.ErrorInfo{Domain: Domain, Reason: "RESOURCE_LIMIT", Metadata: info.Metadata}, retry}},
		{name: "missing metadata", details: []protoadapt.MessageV1{
			&errdetails.ErrorInfo{Domain: Domain, Reason: info.Reason, Metadata: map[string]string{"retryable": "true"}}, retry}},
		{name: "extra metadata", details: []protoadapt.MessageV1{&errdetails.ErrorInfo{Domain: Domain, Reason: info.Reason,
			Metadata: map[string]string{"retryable": "true", "nextAction": "retry_same_request", "other": "value"}}, retry}},
		{name: "wrong action", details: []protoadapt.MessageV1{&errdetails.ErrorInfo{Domain: Domain, Reason: info.Reason,
			Metadata: map[string]string{"retryable": "true", "nextAction": "contact_operator"}}, retry}},
		{name: "not retryable", details: []protoadapt.MessageV1{&errdetails.ErrorInfo{Domain: Domain, Reason: info.Reason,
			Metadata: map[string]string{"retryable": "false", "nextAction": "retry_same_request"}}, retry}},
		{name: "absent duration", details: []protoadapt.MessageV1{info, &errdetails.RetryInfo{}}},
		{name: "zero duration", details: []protoadapt.MessageV1{info, &errdetails.RetryInfo{RetryDelay: durationpb.New(0)}}},
		{name: "negative duration", details: []protoadapt.MessageV1{info, &errdetails.RetryInfo{RetryDelay: durationpb.New(-1)}}},
		{name: "duration above limit", details: []protoadapt.MessageV1{
			info, &errdetails.RetryInfo{RetryDelay: durationpb.New(MaxRetryDelay + time.Nanosecond)}}},
		{name: "invalid duration nanos", details: []protoadapt.MessageV1{
			info, &errdetails.RetryInfo{RetryDelay: &durationpb.Duration{Seconds: 1, Nanos: 1_000_000_000}}}},
		{name: "invalid duration signs", details: []protoadapt.MessageV1{
			info, &errdetails.RetryInfo{RetryDelay: &durationpb.Duration{Seconds: 1, Nanos: -1}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			failure, err := status.New(codes.ResourceExhausted, "request rate limit exceeded").WithDetails(tt.details...)
			if err != nil {
				t.Fatal(err)
			}
			if got := RateLimitDelay(failure); got != 0 {
				t.Errorf("RateLimitDelay = %s, want 0", got)
			}
		})
	}
}

func TestRateLimitDelayRejectsUnexpectedWireFields(t *testing.T) {
	unknown := protowire.AppendTag(nil, 15, protowire.VarintType)
	unknown = protowire.AppendVarint(unknown, 1)
	for _, tt := range []struct {
		name   string
		mutate func(*statuspb.Status)
	}{
		{"wrong code", func(wire *statuspb.Status) { wire.Code = int32(codes.Aborted) }},
		{"nil detail", func(wire *statuspb.Status) { wire.Details[0] = nil }},
		{"foreign Any type URL", func(wire *statuspb.Status) { wire.Details[0].TypeUrl = "foreign.example/google.rpc.ErrorInfo" }},
		{"unknown Status field", func(wire *statuspb.Status) { wire.ProtoReflect().SetUnknown(unknown) }},
		{"unknown Any field", func(wire *statuspb.Status) { wire.Details[0].ProtoReflect().SetUnknown(unknown) }},
		{"malformed ErrorInfo", func(wire *statuspb.Status) { wire.Details[0].Value = []byte{0xff} }},
		{"malformed RetryInfo", func(wire *statuspb.Status) { wire.Details[1].Value = []byte{0xff} }},
		{"unknown ErrorInfo field", func(wire *statuspb.Status) {
			wire.Details[0].Value = append(wire.Details[0].Value, unknown...)
		}},
		{"unknown RetryInfo field", func(wire *statuspb.Status) {
			wire.Details[1].Value = append(wire.Details[1].Value, unknown...)
		}},
		{"unknown duration field", func(wire *statuspb.Status) {
			duration := protowire.AppendTag(nil, 1, protowire.VarintType)
			duration = protowire.AppendVarint(duration, 1)
			wire.Details[1].Value = protowire.AppendTag(nil, 1, protowire.BytesType)
			wire.Details[1].Value = protowire.AppendBytes(wire.Details[1].Value, append(duration, unknown...))
		}},
		{"duplicate metadata entry", func(wire *statuspb.Status) {
			entry := protowire.AppendTag(nil, 1, protowire.BytesType)
			entry = protowire.AppendString(entry, "retryable")
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendString(entry, "true")
			wire.Details[0].Value = protowire.AppendTag(wire.Details[0].Value, 3, protowire.BytesType)
			wire.Details[0].Value = protowire.AppendBytes(wire.Details[0].Value, entry)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire := status.Convert(RateLimited(time.Second)).Proto()
			tt.mutate(wire)
			if got := RateLimitDelay(status.FromProto(wire)); got != 0 {
				t.Errorf("RateLimitDelay = %s, want 0", got)
			}
		})
	}
}
