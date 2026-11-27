// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"testing"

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
