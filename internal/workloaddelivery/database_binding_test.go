// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestDeliveryConfigRequiresDatabaseBindingDigestOnlyForDatabase(t *testing.T) {
	config := deliveryFixture()
	config.KanameOrigin = "https://kaname.example"
	config.VaultOrigin = "https://vault.example"
	file := FileConfig{Delivery: config, PodUIDFile: InputMount + "/" + PodUIDFileName, AssertionFile: InputMount + "/" + TokenFileName,
		Protected: &ProtectedOwner{Origin: "https://prepare.example", FederationTokenAudience: config.Issuer}}
	raw, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeFileConfig(raw)
	if err != nil || decoded.Delivery.Validate() != nil || !slices.Equal(decoded.Delivery.Bindings, config.Bindings) ||
		strings.Count(string(raw), `"databaseBindingDigest":`) != 1 {
		t.Fatalf("delivery config did not preserve only the database digest: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func([]Binding)
	}{
		{"missing database binding digest", func(bindings []Binding) { bindings[2].DatabaseBindingDigest = "" }},
		{"invalid database binding digest", func(bindings []Binding) { bindings[2].DatabaseBindingDigest = "sha256:1234" }},
		{"database digest on a managed binding", func(bindings []Binding) { bindings[0].DatabaseBindingDigest = bindings[2].DatabaseBindingDigest }},
	} {
		t.Run(test.name, func(t *testing.T) {
			tampered := config
			tampered.Bindings = slices.Clone(config.Bindings)
			test.change(tampered.Bindings)
			if err := tampered.Validate(); err != ErrConfig {
				t.Fatalf("invalid delivery binding config yielded %v", err)
			}
		})
	}
}
