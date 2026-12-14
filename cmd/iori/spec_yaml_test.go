// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestYAMLDeclarationMatchesJSONWire(t *testing.T) {
	dir := t.TempDir()
	const declaration = `schemaVersion: "1"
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
`
	jsonPath := filepath.Join(dir, "iori.json")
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
	want := encode(jsonPath)
	for _, name := range []string{"iori.yaml", "iori.yml", "iori.YAML"} {
		path := filepath.Join(dir, name)
		writeFixture(t, path, []byte(declaration))
		if !bytes.Equal(encode(path), want) {
			t.Errorf("%s produced different intent bytes", name)
		}
	}
	for _, name := range []string{"spec.json", "spec"} {
		path := filepath.Join(dir, name)
		writeFixture(t, path, []byte(declaration))
		if _, err := readSpec(path); err == nil {
			t.Errorf("%s accepted a YAML declaration", name)
		}
	}
}

func TestYAMLDeclarationRejectsAmbiguousOrNonDataInput(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"two documents", "schemaVersion: '1'\n---\nschemaVersion: '1'"},
		{"duplicate key", `components: [{kind: web, "ki\u006ed": worker}]`},
		{"anchor", "components: &components []"},
		{"alias", "components: [*component]"},
		{"merge key", "components: [{<<: {kind: web}}]"},
		{"non string key", "components: [{12: port}]"},
		{"tag", "components: !template []"},
		{"ambiguous integer", "components: [{replicas: 0x10}]"},
		{"plain schema version number", "schemaVersion: 1\ncomponents: []"},
		{"plain reference version number", "components: [{route: {id: test-route, version: 4}}]"},
		{"database orders on version 1", "schemaVersion: '1'\ncomponents: []\ndatabaseRequests: []"},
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

func TestYAMLDeclarationLimits(t *testing.T) {
	const limit = 256 << 10
	const declaration = "schemaVersion: '1'\ncomponents: []\n#"
	path := filepath.Join(t.TempDir(), "iori.yaml")
	atLimit := declaration + strings.Repeat("x", limit-len(declaration))
	writeFixture(t, path, []byte(atLimit))
	if _, err := readSpec(path); err != nil {
		t.Fatalf("declaration at the file size limit was rejected: %v", err)
	}
	writeFixture(t, path, []byte(atLimit+"x"))
	if _, err := readSpec(path); err == nil {
		t.Error("accepted a declaration above the file size limit")
	}

	nested := func(arrays int) []byte {
		return []byte("components: " + strings.Repeat("[", arrays) + strings.Repeat("]", arrays))
	}
	if _, err := readSpecYAML(nested(31)); err != nil {
		t.Fatalf("rejected YAML with 32 nested collections: %v", err)
	}
	if _, err := readSpecYAML(nested(32)); err == nil {
		t.Error("accepted YAML with 33 nested collections")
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
