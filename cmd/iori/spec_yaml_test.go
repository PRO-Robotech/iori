// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestYAMLDeclarationMatchesJSONWire(t *testing.T) {
	dir := t.TempDir()
	yamlPath, jsonPath := filepath.Join(dir, "iori.yaml"), filepath.Join(dir, "iori.json")
	writeFixture(t, yamlPath, []byte(`schemaVersion: "1"
components:
  - componentId: web
    kind: web
    replicas: 2
    command:
      values: ["/app/notes"]
    args:
      values: []
    bindings:
      - kind: config
        envName: APP_MARKER
        ref: {id: config-id, version: "4"}
        key: marker
`))
	writeFixture(t, jsonPath, []byte(`{"schemaVersion":"1","components":[{"componentId":"web","kind":"web",`+
		`"replicas":2,"command":{"values":["/app/notes"]},"args":{"values":[]},`+
		`"bindings":[{"kind":"config","envName":"APP_MARKER","ref":{"id":"config-id","version":"4"},"key":"marker"}]}]}`))
	encode := func(path string) []byte {
		t.Helper()
		spec, err := readSpec(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ioriclient.EncodeSpec(spec)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if !bytes.Equal(encode(jsonPath), encode(yamlPath)) {
		t.Fatal("one declaration produced different intent bytes")
	}
}

func TestYAMLDeclarationRejectsAmbiguousOrNonDataInput(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"two documents", "schemaVersion: '1'\n---\nschemaVersion: '1'"},
		{"duplicate key", "components: [{kind: web, kind: worker}]"},
		{"anchor", "components: &components []"},
		{"non string key", "components: [{12: port}]"},
		{"tag", "components: !template []"},
		{"ambiguous integer", "components: [{replicas: 0x10}]"},
		{"plain schema version number", "schemaVersion: 1\ncomponents: []"},
		{"unknown field", "schemaVersion: '1'\ncomponents: []\npassword: hidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "iori.yaml")
			writeFixture(t, path, []byte(tc.input))
			if _, err := readSpec(path); err == nil {
				t.Fatal("unexpectedly accepted an ambiguous declaration")
			}
		})
	}
}

func TestProjectDatabaseOrderIsSentByExistingDeployWire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iori.yaml")
	writeFixture(t, path, []byte(`schemaVersion: "2"
databaseRequests:
  - id: primary
    class: postgres-small
components:
  - componentId: web
    kind: web
`))
	spec, err := readSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ioriclient.EncodeSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"databaseRequests":[{"id":"primary","class":"postgres-small"}]`)) {
		t.Fatalf("declaration lost its database order in the client: %s", raw)
	}
}
