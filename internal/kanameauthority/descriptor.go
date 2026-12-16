// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/PRO-Robotech/iori/internal/kanameregistry"
)

const (
	registrationMethod   = "kaname.cloud.iam.v1.InternalIAMService.CheckRegistration"
	maxDescriptorBytes   = 1 << 20
	timestampMessageName = "google.protobuf.Timestamp"
)

var errDescriptor = errors.New("incompatible Kaname authority descriptor")

// The bindings specify only the fields consumed by Iori. The installed
// descriptor supplies message types, field numbers and enum numbers.
type registrationContract struct {
	method   protoreflect.MethodDescriptor
	outcomes map[protoreflect.EnumNumber]kanameregistry.Outcome
}

type fieldShape struct {
	name      protoreflect.Name
	kind      protoreflect.Kind
	repeated  bool
	timestamp bool
}

var (
	registrationCoordinates = []fieldShape{
		{name: "object", kind: protoreflect.StringKind},
		{name: "account_id", kind: protoreflect.StringKind},
		{name: "project_id", kind: protoreflect.StringKind},
		{name: "ancestors", kind: protoreflect.StringKind, repeated: true},
		{name: "source_version", kind: protoreflect.MessageKind, timestamp: true},
		{name: "model_revision", kind: protoreflect.Int64Kind},
		{name: "model_digest", kind: protoreflect.StringKind},
	}
	registrationRequest = append(slices.Clone(registrationCoordinates), fieldShape{name: "trace_id", kind: protoreflect.StringKind})
	registrationReply   = []fieldShape{
		{name: "outcome", kind: protoreflect.EnumKind},
		{name: "snapshot", kind: protoreflect.MessageKind},
	}
	registrationSnapshot = append(slices.Clone(registrationCoordinates),
		fieldShape{name: "observed_at", kind: protoreflect.MessageKind, timestamp: true},
		fieldShape{name: "active", kind: protoreflect.BoolKind},
		fieldShape{name: "history_complete", kind: protoreflect.BoolKind},
	)
	registrationCreatorRequest = fieldShape{name: "expected_native_creator_subject_id", kind: protoreflect.StringKind}
	registrationCreatorMatch   = fieldShape{name: "native_creator_matched", kind: protoreflect.BoolKind}
	registrationSnapshotFields = append(slices.Clone(registrationSnapshot), registrationCreatorMatch)
	exchangeRequest            = []fieldShape{
		{name: "access_token", kind: protoreflect.BytesKind},
		{name: "iori_metadata_jws", kind: protoreflect.BytesKind},
		{name: "vault_role_jws", kind: protoreflect.BytesKind},
	}
	exchangeReply = []fieldShape{
		{name: "grant_jwt", kind: protoreflect.StringKind},
		{name: "expires_at", kind: protoreflect.MessageKind, timestamp: true},
	}
)

func loadDescriptorFiles(raw []byte) (*protoregistry.Files, error) {
	var set descriptorpb.FileDescriptorSet
	if len(raw) == 0 || len(raw) > maxDescriptorBytes || proto.Unmarshal(raw, &set) != nil {
		return nil, errDescriptor
	}
	files, err := protodesc.NewFiles(&set)
	if err != nil {
		return nil, errDescriptor
	}
	return files, nil
}

func bindRegistration(files *protoregistry.Files) (registrationContract, error) {
	descriptor, err := files.FindDescriptorByName(registrationMethod)
	method, ok := descriptor.(protoreflect.MethodDescriptor)
	if err != nil || !ok || !unaryShape(method, registrationRequest, registrationReply) {
		return registrationContract{}, errDescriptor
	}
	reply := method.Output().Fields()
	snapshot := reply.ByName("snapshot").Message()
	if !matchesShape(snapshot, registrationSnapshot) {
		return registrationContract{}, errDescriptor
	}
	creator := method.Input().Fields().ByName(registrationCreatorRequest.name)
	matched := snapshot.Fields().ByName(registrationCreatorMatch.name)
	if (creator != nil || matched != nil) && (creator == nil || matched == nil ||
		creator.Number() != 9 || matched.Number() != 11 ||
		!matchesShape(method.Input(), []fieldShape{registrationCreatorRequest}) ||
		!matchesShape(snapshot, []fieldShape{registrationCreatorMatch})) {
		return registrationContract{}, errDescriptor
	}
	outcomes := bindOutcomes(reply.ByName("outcome").Enum())
	if outcomes == nil {
		return registrationContract{}, errDescriptor
	}
	return registrationContract{method: method, outcomes: outcomes}, nil
}

func bindExchange(files *protoregistry.Files, issuerMethod string) (protoreflect.MethodDescriptor, error) {
	descriptor, err := files.FindDescriptorByName(protoreflect.FullName(issuerMethod))
	method, ok := descriptor.(protoreflect.MethodDescriptor)
	if err != nil || !ok || !unaryShape(method, exchangeRequest, exchangeReply) {
		return nil, errDescriptor
	}
	return method, nil
}

func unaryShape(method protoreflect.MethodDescriptor, request, reply []fieldShape) bool {
	return method != nil && !method.IsStreamingClient() && !method.IsStreamingServer() &&
		matchesShape(method.Input(), request) && matchesShape(method.Output(), reply)
}

func matchesShape(message protoreflect.MessageDescriptor, shape []fieldShape) bool {
	fields := message.Fields()
	for i := range fields.Len() {
		if fields.Get(i).Cardinality() == protoreflect.Required {
			return false
		}
	}
	for _, expected := range shape {
		field := fields.ByName(expected.name)
		if field == nil || field.Kind() != expected.kind || field.IsMap() || field.IsList() != expected.repeated || field.HasDefault() {
			return false
		}
		if oneof := field.ContainingOneof(); oneof != nil && !oneof.IsSynthetic() {
			return false
		}
		if expected.timestamp && !isTimestamp(field.Message()) {
			return false
		}
	}
	return true
}

func isTimestamp(message protoreflect.MessageDescriptor) bool {
	if message.FullName() != timestampMessageName || message.Fields().Len() != 2 {
		return false
	}
	return timestampScalar(message.Fields().ByNumber(1), "seconds", protoreflect.Int64Kind) &&
		timestampScalar(message.Fields().ByNumber(2), "nanos", protoreflect.Int32Kind)
}

func timestampScalar(field protoreflect.FieldDescriptor, name protoreflect.Name, kind protoreflect.Kind) bool {
	return field != nil && field.Name() == name && field.Kind() == kind && field.Cardinality() == protoreflect.Optional &&
		field.ContainingOneof() == nil && !field.HasDefault()
}

func bindOutcomes(enum protoreflect.EnumDescriptor) map[protoreflect.EnumNumber]kanameregistry.Outcome {
	wanted := [...]kanameregistry.Outcome{
		kanameregistry.Confirmed, kanameregistry.NeverRegistered, kanameregistry.MissingOrMismatch,
		kanameregistry.Unavailable, kanameregistry.PermissionDenied,
	}
	values := enum.Values()
	for _, prefix := range []string{"", "REGISTRATION_OUTCOME_", "CHECK_REGISTRATION_OUTCOME_", "OUTCOME_"} {
		mapped := make(map[protoreflect.EnumNumber]kanameregistry.Outcome, len(wanted))
		for _, outcome := range wanted {
			value := values.ByName(protoreflect.Name(prefix + string(outcome)))
			if value == nil || value.Number() == 0 {
				break
			}
			mapped[value.Number()] = outcome
		}
		if len(mapped) == len(wanted) && !outcomeAliases(values, mapped) {
			return mapped
		}
	}
	return nil
}

func outcomeAliases(values protoreflect.EnumValueDescriptors, outcomes map[protoreflect.EnumNumber]kanameregistry.Outcome) bool {
	count := 0
	for i := range values.Len() {
		if _, known := outcomes[values.Get(i).Number()]; known {
			count++
		}
	}
	return count != len(outcomes)
}

func onlyMappedFields(message protoreflect.Message, shape []fieldShape) bool {
	if len(message.GetUnknown()) != 0 {
		return false
	}
	valid := true
	message.Range(func(field protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		valid = !field.IsExtension() && slices.ContainsFunc(shape, func(expected fieldShape) bool {
			return expected.name == field.Name()
		})
		return valid
	})
	return valid
}
