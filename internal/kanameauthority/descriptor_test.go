// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const fixturePackage = "kaname.cloud.iam.v1"

func TestOpenValidatesOwnerDescriptor(t *testing.T) {
	peers := newTestPeers(t, "")
	for _, tc := range []struct {
		name   string
		change func(*descriptorpb.FileDescriptorSet)
	}{
		{name: "valid"},
		{name: "missing registration", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].Service[0].Method = set.File[0].Service[0].Method[1:]
		}},
		{name: "missing exchange", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].Service[0].Method = set.File[0].Service[0].Method[:1]
		}},
		{name: "server-streaming", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].Service[0].Method[1].ServerStreaming = proto.Bool(true)
		}},
		{name: "method in other service", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].Service[0].Name = proto.String("DifferentService")
		}},
		{name: "wrong scalar type", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].MessageType[3].Field[1].Type = descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
		}},
		{name: "wrong cardinality", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].MessageType[0].Field[3].Label = descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()
		}},
		{name: "nonstandard timestamp wire", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[1].MessageType[0].Field[0].Number = proto.Int32(9)
		}},
		{name: "missing timestamp import", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File = set.File[:1]
		}},
		{name: "missing outcome", change: func(set *descriptorpb.FileDescriptorSet) {
			set.File[0].EnumType[0].Value[1].Name = proto.String("REGISTRATION_OUTCOME_OTHER")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := testDescriptorSet()
			if tc.change != nil {
				tc.change(set)
			}
			client, err := Open(marshalTestDescriptor(t, set), peers.registration, peers.exchange)
			if tc.change == nil {
				if err != nil {
					t.Fatal(err)
				}
				if err := client.Close(); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || client != nil {
				t.Fatal("incompatible descriptor opened authority clients")
			}
		})
	}
	for _, bad := range [][]byte{nil, {0xff}} {
		if client, err := Open(bad, peers.registration, peers.exchange); err == nil || client != nil {
			t.Fatal("invalid descriptor opened authority clients")
		}
	}
}

func marshalTestDescriptor(t *testing.T, set *descriptorpb.FileDescriptorSet) []byte {
	t.Helper()
	raw, err := proto.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// testDescriptorSet builds a synthetic fixture with field and enum numbers
// independent of any production Kaname descriptor.
func testDescriptorSet() *descriptorpb.FileDescriptorSet {
	const (
		text       = descriptorpb.FieldDescriptorProto_TYPE_STRING
		number     = descriptorpb.FieldDescriptorProto_TYPE_INT64
		message    = descriptorpb.FieldDescriptorProto_TYPE_MESSAGE
		enumerated = descriptorpb.FieldDescriptorProto_TYPE_ENUM
		boolean    = descriptorpb.FieldDescriptorProto_TYPE_BOOL
		blob       = descriptorpb.FieldDescriptorProto_TYPE_BYTES
		timestamp  = ".google.protobuf.Timestamp"
	)
	var qualified = "." + fixturePackage + "."
	newCoordinates := func() []*descriptorpb.FieldDescriptorProto {
		return []*descriptorpb.FieldDescriptorProto{
			testField("object", 21, text, ""),
			testField("account_id", 22, text, ""),
			testField("project_id", 23, text, ""),
			{
				Name: proto.String("ancestors"), Number: proto.Int32(24),
				Label: descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(), Type: text.Enum(),
			},
			testField("source_version", 25, message, timestamp),
			testField("model_revision", 26, number, ""),
			testField("model_digest", 27, text, ""),
		}
	}
	newMessage := func(name string, fields ...*descriptorpb.FieldDescriptorProto) *descriptorpb.DescriptorProto {
		return &descriptorpb.DescriptorProto{Name: proto.String(name), Field: fields}
	}
	valueNames := []string{"UNSPECIFIED", "CONFIRMED", "NEVER_REGISTERED", "MISSING_OR_MISMATCH", "UNAVAILABLE", "PERMISSION_DENIED"}
	outcome := &descriptorpb.EnumDescriptorProto{Name: proto.String("RegistrationOutcome")}
	for i, name := range valueNames {
		outcome.Value = append(outcome.Value, &descriptorpb.EnumValueDescriptorProto{
			Name: proto.String("REGISTRATION_OUTCOME_" + name), Number: proto.Int32(int32(i * 7)),
		})
	}
	owner := &descriptorpb.FileDescriptorProto{
		Name: proto.String("fixture/owner.proto"), Package: proto.String(fixturePackage), Syntax: proto.String("proto3"),
		Dependency: []string{"google/protobuf/timestamp.proto"},
		EnumType:   []*descriptorpb.EnumDescriptorProto{outcome},
		MessageType: []*descriptorpb.DescriptorProto{
			newMessage("RegistrationInput", append(newCoordinates(), testField("trace_id", 28, text, ""))...),
			newMessage("RegistrationOutput", testField("outcome", 29, enumerated, qualified+"RegistrationOutcome"),
				testField("snapshot", 30, message, qualified+"RegistrationObservation")),
			newMessage("RegistrationObservation", append(newCoordinates(),
				testField("observed_at", 33, message, timestamp), testField("active", 34, boolean, ""),
				testField("history_complete", 35, boolean, ""))...),
			newMessage("ExchangeInput", testField("access_token", 41, blob, ""),
				testField("iori_metadata_jws", 42, blob, ""), testField("vault_role_jws", 43, blob, "")),
			newMessage("ExchangeOutput", testField("grant_jwt", 44, text, ""),
				testField("expires_at", 45, message, timestamp)),
		},
		Service: []*descriptorpb.ServiceDescriptorProto{
			{Name: proto.String("InternalIAMService"), Method: []*descriptorpb.MethodDescriptorProto{
				{Name: proto.String("CheckRegistration"), InputType: proto.String(qualified + "RegistrationInput"), OutputType: proto.String(qualified + "RegistrationOutput")},
				{Name: proto.String("ExchangeVaultGrant"), InputType: proto.String(qualified + "ExchangeInput"), OutputType: proto.String(qualified + "ExchangeOutput")},
			}},
		},
	}
	return &descriptorpb.FileDescriptorSet{
		File: []*descriptorpb.FileDescriptorProto{owner, protodesc.ToFileDescriptorProto(timestamppb.File_google_protobuf_timestamp_proto)},
	}
}

func testField(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type, typeName string) *descriptorpb.FieldDescriptorProto {
	field := &descriptorpb.FieldDescriptorProto{
		Name: proto.String(name), Number: proto.Int32(number), Type: kind.Enum(), Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
	}
	if typeName != "" {
		field.TypeName = proto.String(typeName)
	}
	return field
}
