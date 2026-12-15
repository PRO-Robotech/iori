//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestReferenceCatalogLoadsIndependently(t *testing.T) {
	installed, err := Load(writeInstalledFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name                        string
		emptyRoutes, emptyDatabases bool
	}{
		{name: "both installed"},
		{name: "routes empty", emptyRoutes: true},
		{name: "databases empty", emptyDatabases: true},
		{name: "both empty", emptyRoutes: true, emptyDatabases: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var empty ReferenceCatalog
			if err := decodeStrictJSON([]byte(`{"emptyCatalog":true}`), &empty, "reference catalog"); err != nil {
				t.Fatal(err)
			}
			config := installed
			if test.emptyRoutes {
				config.Platform.References.Routes = empty
			}
			if test.emptyDatabases {
				config.Platform.References.Databases = empty
			}
			got, err := config.loadReferenceOwners()
			if err != nil {
				t.Fatal(err)
			}
			if got.InstallationID != config.InstallationID || got.EmptyRoutes != test.emptyRoutes || got.EmptyDatabases != test.emptyDatabases {
				t.Fatal("lost installation scope or explicit empty catalog choice")
			}
			check := func(owner ownerhttp.Config, name string, empty bool) {
				t.Helper()
				if empty {
					if owner.Origin != "" || owner.PeerURI != "" || owner.Timeout != 0 || owner.RootCAs != nil ||
						len(owner.ClientCertificate.Certificate) != 0 {
						t.Fatalf("empty %s catalog loaded an owner", name)
					}
				} else if owner.Origin != "https://"+name+".test" || owner.PeerURI != "spiffe://test/"+name ||
					owner.Timeout != time.Second || owner.RootCAs == nil || len(owner.ClientCertificate.Certificate) != 1 {
					t.Fatalf("installed %s catalog lost its exact owner trust", name)
				}
			}
			check(got.Routes, "routes", test.emptyRoutes)
			check(got.Databases, "databases", test.emptyDatabases)
		})
	}
}

func TestReferenceCatalogRejectsMissingOrAmbiguousProfile(t *testing.T) {
	for _, test := range []struct {
		name, document, section string
	}{
		{"missing routes", `{"databases":{"emptyCatalog":true}}`, "route"},
		{"missing databases", `{"routes":{"emptyCatalog":true}}`, "database"},
		{"empty object", `{"routes":{"emptyCatalog":true},"databases":{}}`, "database"},
		{"explicit false without owner", `{"routes":{"emptyCatalog":false},"databases":{"emptyCatalog":true}}`, "route"},
		{"empty plus owner", `{"routes":{"emptyCatalog":true,"owner":{}},"databases":{"emptyCatalog":true}}`, "route"},
		{"empty plus timeout", `{"routes":{"emptyCatalog":true},"databases":{"emptyCatalog":true,"timeout":"1s"}}`, "database"},
		{"partial owner", `{"routes":{"emptyCatalog":true},"databases":{"owner":{"origin":"https://databases.test"}}}`, "database"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var config Config
			if err := decodeStrictJSON([]byte(test.document), &config.Platform.References, "reference configuration"); err != nil {
				t.Fatal(err)
			}
			if got, err := config.loadReferenceOwners(); got != nil || err == nil || !strings.Contains(err.Error(), "load "+test.section+" metadata catalog") {
				t.Fatalf("loadReferenceOwners = %v, want the %s configuration error", err, test.section)
			}
		})
	}
	for _, document := range []string{
		`{"routes":{"emptyCatalog":true,"owner":null}}`,
		`{"databases":{"emptyCatalog":true,"timeout":null}}`,
		`{"routes":{"emptyCatalog":true,"emptyCatalog":false}}`,
	} {
		var config ReferenceConfig
		if err := decodeStrictJSON([]byte(document), &config, "reference configuration"); err == nil {
			t.Errorf("accepted malformed reference configuration %s", document)
		}
	}
}
