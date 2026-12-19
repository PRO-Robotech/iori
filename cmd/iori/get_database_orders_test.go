// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	dbCatalogEnv    = "ien-0123456789abcdefg"
	dbCatalogSource = "db-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dbCatalogOther  = "db-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func databaseOrderCatalogFixture() *ioriv1.EnvironmentView {
	return &ioriv1.EnvironmentView{
		Environment:       &ioriv1.Environment{Id: dbCatalogEnv, Name: "private-environment-name", Registration: "confirmed"},
		WritePrecondition: proto.String("private-write-precondition"),
		SpecState:         proto.String("present"),
		Current: &ioriv1.SpecSnapshot{Revision: 12, Spec: &ioriv1.ApplicationSpec{
			SchemaVersion: "2",
			DatabaseRequests: []*ioriv1.DatabaseRequest{
				{Id: "analytics", Class: spec.DatabaseClassPostgresSmall},
				{Id: "primary", Class: spec.DatabaseClassPostgresSmall},
			},
			Components: []*ioriv1.ComponentSpec{{
				ComponentId: "private-component",
				Bindings: []*ioriv1.EnvBinding{{
					Kind: "secret", EnvName: "PRIVATE_PASSWORD", Key: "private-key",
					Ref: &ioriv1.ExternalRef{Id: "private-secret-ref", Version: "private-vault-version"},
				}},
			}},
		}},
		DatabaseOrderTargets: []*ioriv1.DatabaseOrderTarget{
			{RequestId: "analytics", SourceId: dbCatalogOther},
			{RequestId: "primary", SourceId: dbCatalogSource},
		},
	}
}

func TestWriteDatabaseOrderCatalog(t *testing.T) {
	wantRows := []string{"REQUEST", "ID", "SOURCE", "ID", "CLASS",
		"analytics", dbCatalogOther, "postgres-small",
		"primary", dbCatalogSource, "postgres-small"}
	wantWideRows := []string{"REQUEST", "ID", "SOURCE", "ID", "CLASS", "ENV", "ID", "REVISION",
		"analytics", dbCatalogOther, "postgres-small", dbCatalogEnv, "12",
		"primary", dbCatalogSource, "postgres-small", dbCatalogEnv, "12"}
	wantJSON := `{"databases":[{"requestId":"analytics","class":"postgres-small","sourceId":"` + dbCatalogOther +
		`"},{"requestId":"primary","class":"postgres-small","sourceId":"` + dbCatalogSource + `"}]}` + "\n"

	for _, format := range []string{"table", "wide", "name", "json"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeDatabaseOrderCatalog(&out, format, databaseOrderCatalogFixture()); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			switch format {
			case "table":
				if !slices.Equal(strings.Fields(got), wantRows) {
					t.Fatalf("table output = %q", got)
				}
			case "wide":
				if !slices.Equal(strings.Fields(got), wantWideRows) {
					t.Fatalf("wide output = %q", got)
				}
			case "name":
				if want := "database/" + dbCatalogOther + "\ndatabase/" + dbCatalogSource + "\n"; got != want {
					t.Fatalf("name output = %q, want %q", got, want)
				}
			case "json":
				if got != wantJSON {
					t.Fatalf("JSON output = %q, want %q", got, wantJSON)
				}
			}
		})
	}
}

func TestWriteDatabaseOrderCatalogWithoutOrders(t *testing.T) {
	views := map[string]*ioriv1.EnvironmentView{
		"pending": {Environment: &ioriv1.Environment{Id: dbCatalogEnv, Registration: "pending"}},
		"absent":  {Environment: &ioriv1.Environment{Id: dbCatalogEnv, Registration: "confirmed"}, SpecState: proto.String("absent")},
		"schema1": {
			Environment: &ioriv1.Environment{Id: dbCatalogEnv, Registration: "confirmed"},
			SpecState:   proto.String("present"),
			Current:     &ioriv1.SpecSnapshot{Revision: 3, Spec: &ioriv1.ApplicationSpec{SchemaVersion: "1"}},
		},
	}
	for name, view := range views {
		t.Run(name, func(t *testing.T) {
			for format, want := range map[string]string{
				"table": "No databases found.\n",
				"wide":  "No databases found.\n",
				"name":  "",
				"json":  "{\"databases\":[]}\n",
			} {
				var out bytes.Buffer
				if err := writeDatabaseOrderCatalog(&out, format, view); err != nil || out.String() != want {
					t.Errorf("%s output = %q, error = %v, want %q", format, out.String(), err, want)
				}
			}
		})
	}
}

func TestWriteDatabaseOrderCatalogRejectsInconsistentTargets(t *testing.T) {
	tests := map[string]func(*ioriv1.EnvironmentView){
		"omitted": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets = nil
		},
		"partial": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets = view.DatabaseOrderTargets[:1]
		},
		"extra": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests = view.Current.Spec.DatabaseRequests[:1]
		},
		"unmatched request": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets[1].RequestId = "private-order"
		},
		"malformed request": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests[1].Id = "private/request"
			view.DatabaseOrderTargets[1].RequestId = "private/request"
		},
		"unpublished source": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets[1].SourceId = ""
		},
		"malformed source": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets[1].SourceId = "private-provider-uri"
		},
		"duplicate source": func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets[1].SourceId = view.DatabaseOrderTargets[0].SourceId
		},
		"duplicate order": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests[1].Id = view.Current.Spec.DatabaseRequests[0].Id
			view.DatabaseOrderTargets[1].RequestId = view.DatabaseOrderTargets[0].RequestId
		},
		"target order": func(view *ioriv1.EnvironmentView) {
			slices.Reverse(view.DatabaseOrderTargets)
		},
		"noncanonical order": func(view *ioriv1.EnvironmentView) {
			slices.Reverse(view.DatabaseOrderTargets)
			slices.Reverse(view.Current.Spec.DatabaseRequests)
		},
		"unrecognized class": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests[1].Class = "private-class"
		},
		"wrong schema": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.SchemaVersion = "1"
		},
		"schema2 without orders": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests = nil
			view.DatabaseOrderTargets = nil
		},
		"no declaration": func(view *ioriv1.EnvironmentView) {
			view.Current = nil
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			view := databaseOrderCatalogFixture()
			mutate(view)
			for _, format := range []string{"table", "wide", "name", "json"} {
				var out bytes.Buffer
				err := writeDatabaseOrderCatalog(&out, format, view)
				if !errors.Is(err, errDatabaseOrderTargets) || out.Len() != 0 || strings.Contains(err.Error(), "private") {
					t.Errorf("%s output = %q, error = %v", format, out.String(), err)
				}
				if name == "omitted" && (err == nil || !strings.Contains(err.Error(), "no registration targets were published")) {
					t.Errorf("%s missing-target error = %v", format, err)
				}
			}
		})
	}
}

type databaseOrderCatalogErrorWriter struct{ err error }

func (w databaseOrderCatalogErrorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteDatabaseOrderCatalogPropagatesOutputError(t *testing.T) {
	errWrite := errors.New("test output error")
	for _, format := range []string{"table", "wide", "name", "json"} {
		if err := writeDatabaseOrderCatalog(databaseOrderCatalogErrorWriter{errWrite}, format, databaseOrderCatalogFixture()); !errors.Is(err, errWrite) {
			t.Errorf("%s output error = %v", format, err)
		}
	}
}
