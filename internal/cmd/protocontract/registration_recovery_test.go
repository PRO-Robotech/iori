// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestRegistrationRecoveryOpenAPIContract(t *testing.T) {
	type schema struct {
		Type       string
		Required   []string
		Properties map[string]struct {
			Type string
			Ref  string `yaml:"$ref"`
		}
		If struct {
			Required   []string
			Properties map[string]struct{ Const bool }
		}
		Then struct{ Required []string }
		Else struct {
			Not struct {
				AnyOf []struct{ Required []string } `yaml:"anyOf"`
			}
		}
	}
	raw, err := os.ReadFile("../../../docs/product/production/openapi-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name, In string
				Required bool
			}
		}
		Components struct{ Schemas map[string]schema }
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	parameters := doc.Paths["/reservations/{operation_id}:recoverRegistration"]["post"].Parameters
	for _, name := range []string{wirejson.RegistrationAuthorizationHeader, "Idempotency-Key"} {
		index := slices.IndexFunc(parameters, func(parameter struct {
			Name, In string
			Required bool
		}) bool {
			return parameter.Name == name
		})
		if index < 0 || parameters[index].In != "header" || parameters[index].Required {
			t.Errorf("expected conditional claim header %q", name)
		}
	}
	claimFields := []string{"clusterId", "workloadAudience", "claimProfile"}
	input := doc.Components.Schemas["RecoverRegistrationInput"]
	if !slices.Equal(input.Required, []string{"recoveryProfile"}) ||
		!slices.Equal(input.If.Required, []string{"claimWorkload"}) || !input.If.Properties["claimWorkload"].Const ||
		!slices.Equal(input.Then.Required, claimFields) {
		t.Fatal("OpenAPI recovery and claim requirements differ")
	}
	var readForbidden []string
	for _, forbidden := range input.Else.Not.AnyOf {
		readForbidden = append(readForbidden, forbidden.Required...)
	}
	if !slices.Equal(readForbidden, claimFields) {
		t.Fatal("OpenAPI allows claim fields on a read")
	}
	if input.Properties["claimProfile"].Ref != "#/components/schemas/RegistrationRecoveryClaimProfile" {
		t.Fatal("OpenAPI claim uses a different profile schema")
	}

	for name, descriptor := range map[string]protoreflect.MessageDescriptor{
		"RecoverRegistrationInput":         (&ioriv1.RecoverRegistrationInput{}).ProtoReflect().Descriptor(),
		"RegistrationRecoveryClaimProfile": (&ioriv1.RegistrationRecoveryClaimProfile{}).ProtoReflect().Descriptor(),
		"RegistrationRecovery":             (&ioriv1.RegistrationRecovery{}).ProtoReflect().Descriptor(),
	} {
		schema := doc.Components.Schemas[name]
		fields := descriptor.Fields()
		if len(schema.Properties) != fields.Len() {
			t.Errorf("%s: OpenAPI has %d fields, protobuf %d", name, len(schema.Properties), fields.Len())
		}
		for i := range fields.Len() {
			field := fields.Get(i)
			if _, present := schema.Properties[field.JSONName()]; !present {
				t.Errorf("%s: OpenAPI omits %q", name, field.JSONName())
			}
		}
	}
	profile := doc.Components.Schemas["RegistrationRecoveryClaimProfile"]
	if len(profile.Required) != len(profile.Properties) {
		t.Fatal("OpenAPI claim accepts an incomplete profile")
	}
	response := doc.Components.Schemas["RegistrationRecovery"]
	if response.Properties["workloadClaimed"].Type != "boolean" || slices.Contains(response.Required, "workloadClaimed") ||
		!(&ioriv1.RegistrationRecovery{}).ProtoReflect().Descriptor().Fields().ByJSONName("workloadClaimed").HasPresence() {
		t.Fatal("workload claim decision must distinguish explicit false and absent")
	}
}
