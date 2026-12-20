// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	dbCatalogEnv    = "ien-0123456789abcdefg"
	dbCatalogSource = "db-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dbCatalogOther  = "db-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func databaseOrderCatalogFixture() *ioriv1.EnvironmentView {
	created := timestamppb.New(time.Unix(1700000000, 0))
	return &ioriv1.EnvironmentView{
		Environment: &ioriv1.Environment{
			Id: dbCatalogEnv, Name: "private-environment-name", Registration: "confirmed", CreatedAt: created,
			ApplicationId: getTestApp, AccountId: "private-account", ProjectId: "private-project",
		},
		WritePrecondition: proto.String("private-write-precondition"),
		SpecState:         proto.String("present"),
		Current: &ioriv1.SpecSnapshot{
			Revision: 12, NormalizationVersion: 1, CreatedAt: created, SpecDigest: describeTestDigest,
			Spec: &ioriv1.ApplicationSpec{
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
			},
		},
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
			if err := writeDatabaseOrderCatalog(&out, format, "", databaseOrderCatalogFixture()); err != nil {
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
				if err := writeDatabaseOrderCatalog(&out, format, "", view); err != nil || out.String() != want {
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
		"over order limit": func(view *ioriv1.EnvironmentView) {
			view.Current.Spec.DatabaseRequests = make([]*ioriv1.DatabaseRequest, spec.MaxDatabaseRequests+1)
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
			for _, sourceID := range []string{"", dbCatalogOther} {
				for _, format := range []string{"table", "wide", "name", "json"} {
					var out bytes.Buffer
					err := writeDatabaseOrderCatalog(&out, format, sourceID, view)
					if !errors.Is(err, errDatabaseOrderTargets) || out.Len() != 0 || strings.Contains(err.Error(), "private") {
						t.Errorf("%s, SOURCE ID %q: output = %q, error = %v", format, sourceID, out.String(), err)
					}
					if name == "omitted" && (err == nil || !strings.Contains(err.Error(), "no registration targets were published")) {
						t.Errorf("%s, SOURCE ID %q: missing-target error = %v", format, sourceID, err)
					}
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
		if err := writeDatabaseOrderCatalog(databaseOrderCatalogErrorWriter{errWrite}, format, "", databaseOrderCatalogFixture()); !errors.Is(err, errWrite) {
			t.Errorf("%s output error = %v", format, err)
		}
	}
}

const dbCatalogEnvFlag = " --env " + dbCatalogEnv

func TestGetDatabaseOrdersRejectsInvalidSyntax(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	for _, args := range []string{
		"get database/" + dbCatalogSource,
		"get database/" + dbCatalogSource + " --env ien-private",
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + dbCatalogEnvFlag,
		"get databases" + dbCatalogEnvFlag + dbCatalogEnvFlag,
		"get database primary" + dbCatalogEnvFlag,
		"get database/private" + dbCatalogEnvFlag,
		"get database/" + dbCatalogSource + "/private" + dbCatalogEnvFlag,
		"get database/" + dbCatalogEnvFlag,
		"get database " + strings.ToUpper(dbCatalogSource) + dbCatalogEnvFlag,
		"get databases/" + dbCatalogSource + dbCatalogEnvFlag,
		"get databases " + dbCatalogSource + dbCatalogEnvFlag,
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + " --app " + getTestApp,
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + " --project " + getTestProject,
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + " --account acc00000000000000001",
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + " --page-size 1",
		"get database/" + dbCatalogSource + dbCatalogEnvFlag + " --page-token private-token",
		"get databases" + dbCatalogEnvFlag + " --page-token=",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 2 ||
			out.Len() != 0 || !strings.Contains(diag.String(), "iori get database") || strings.Contains(diag.String(), "private") {
			t.Errorf("%q exited %d, stdout %q, stderr %q", args, code, &out, &diag)
		}
	}
}

func TestDatabaseSelectionKeepsOrderAndSourceTogether(t *testing.T) {
	view := databaseOrderCatalogFixture()
	for _, name := range []string{"primary", "database/" + dbCatalogSource} {
		entry, err := selectedDatabaseOrder(view, dbCatalogEnv, name)
		if err != nil || entry.SourceID != dbCatalogSource || entry.RequestID != "primary" {
			t.Fatalf("wrong selection for %s: %+v, %v", name, entry, err)
		}
		for _, verb := range []string{"get", "grant", "revoke"} {
			args := []string{verb, "--env", "env/" + dbCatalogEnv, "--app", "app/" + getTestApp, "--database", name,
				"--binding", "grant/acb00000000000000001"}
			opts, err := parseAdminWorkload(args)
			if err != nil || opts.envID != dbCatalogEnv || opts.itemKind != "database" || opts.itemID != name ||
				opts.lookup != (verb == "get") || opts.revoke != (verb == "revoke") {
				t.Fatalf("workload %s changed the selection: %+v, %v", verb, opts, err)
			}
		}
	}
	for _, wrong := range []string{"database/primary", dbCatalogSource, "database/", "database/" + dbCatalogSource + "/x", "secret/" + dbCatalogSource} {
		if validOrderArgument(wrong) {
			t.Errorf("invalid typed database selector %q", wrong)
		}
	}
	for _, change := range []func(*ioriv1.EnvironmentView){
		func(v *ioriv1.EnvironmentView) { v.Environment.Id = "ien-00000000000000002" },
		func(v *ioriv1.EnvironmentView) { v.Environment.Registration = "pending" },
		func(v *ioriv1.EnvironmentView) { v.DatabaseOrderTargets[0].SourceId = dbCatalogSource },
		func(v *ioriv1.EnvironmentView) { v.DatabaseOrderTargets[1].RequestId = "foreign" },
		func(v *ioriv1.EnvironmentView) { v.DatabaseOrderTargets = nil },
	} {
		changed := proto.CloneOf(view)
		change(changed)
		if _, err := selectedDatabaseOrder(changed, dbCatalogEnv, "database/"+dbCatalogSource); !errors.Is(err, errDatabaseOrderTargets) {
			t.Errorf("accepted a stale or mismatched environment: %v", err)
		}
	}
}

func TestLogsResolveTypedDatabaseOnlyInsideSelectedEnvironment(t *testing.T) {
	raw, err := protojson.Marshal(databaseOrderCatalogFixture())
	if err != nil {
		t.Fatal(err)
	}
	var lookups, reads atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" ||
			r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
			t.Error("typed log reads must use the Iori user only")
		}
		switch r.URL.Path {
		case "/iori/v1/environments/" + dbCatalogEnv:
			lookups.Add(1)
			_, _ = w.Write(raw)
		case logEnvPath + "databaseLogs":
			reads.Add(1)
			if r.URL.Query().Get("database") != "primary" || strings.Contains(r.URL.RequestURI(), dbCatalogSource) {
				t.Error("databaseLogs did not receive the canonical request ID")
			}
			fmt.Fprint(w, `{"start":1700000000,"end":1700000120,"limit":100,"events":[]}`)
		default:
			t.Error("unexpected database log request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	for _, tc := range []struct {
		argument               string
		code                   int
		wantLookups, wantReads int32
	}{
		{"database/" + dbCatalogSource, 0, 1, 1},
		{"database/db-" + strings.Repeat("c", 64), 5, 2, 1},
		{"primary", 0, 2, 2},
	} {
		var out, diag bytes.Buffer
		code := run(t.Context(), []string{"logs", "env/" + dbCatalogEnv, "--source", "db", "--database", tc.argument,
			"--start", "1700000000", "--end", "1700000120", "-o", "json"}, &out, &diag)
		if code != tc.code || lookups.Load() != tc.wantLookups || reads.Load() != tc.wantReads ||
			(code != 0 && out.Len() != 0) || strings.Contains(out.String()+diag.String(), "private") {
			t.Fatalf("%s code=%d lookups=%d reads=%d output=%q diagnostic=%q", tc.argument, code, lookups.Load(), reads.Load(), out.String(), diag.String())
		}
	}
}

func TestGetDatabaseOrdersNameRoundTrip(t *testing.T) {
	body, err := protojson.Marshal(databaseOrderCatalogFixture())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/iori/v1/environments/"+dbCatalogEnv ||
			r.ContentLength != 0 || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" ||
			r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
			t.Errorf("unexpected database catalog request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, string(body))
	}))
	read := func(args string) string {
		t.Helper()
		var out, diag bytes.Buffer
		before := calls.Load()
		if code := run(t.Context(), strings.Fields(args), &out, &diag); code != 0 || diag.Len() != 0 || calls.Load()-before != 1 {
			t.Fatalf("%q exited %d, stdout %q, stderr %q, calls %d", args, code, &out, &diag, calls.Load()-before)
		}
		return out.String()
	}
	names := read("get databases" + dbCatalogEnvFlag + " -o name")
	if names != "database/"+dbCatalogOther+"\ndatabase/"+dbCatalogSource+"\n" {
		t.Fatalf("names = %q", names)
	}
	qualifiedName := strings.Fields(names)[1]
	for _, tc := range []struct{ format, want string }{
		{"table", "REQUEST ID SOURCE ID CLASS primary " + dbCatalogSource + " postgres-small"},
		{"wide", "REQUEST ID SOURCE ID CLASS ENV ID REVISION primary " + dbCatalogSource + " postgres-small " + dbCatalogEnv + " 12"},
		{"json", `{"requestId":"primary","class":"postgres-small","sourceId":"` + dbCatalogSource + `"}` + "\n"},
		{"name", qualifiedName + "\n"},
	} {
		for _, selector := range []string{qualifiedName, "database " + dbCatalogSource} {
			args := "get " + selector + dbCatalogEnvFlag + " -o " + tc.format
			got := read(args)
			if tc.format == "table" || tc.format == "wide" {
				got = strings.Join(strings.Fields(got), " ")
			}
			if got != tc.want {
				t.Errorf("%q output = %q, want %q", args, got, tc.want)
			}
		}
	}
}

func TestGetDatabaseOrdersDistinguishesMissingFromUnreadable(t *testing.T) {
	fixtureJSON := func(change func(*ioriv1.EnvironmentView)) string {
		t.Helper()
		view := databaseOrderCatalogFixture()
		change(view)
		body, err := protojson.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const forbidden = `{"code":7,"message":"private remote payload","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`
	const notFound = `{"code":5,"message":"private remote payload","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"TARGET_NOT_FOUND"}]}`
	for _, tc := range []struct {
		name, body, sourceID, diagnostic string
		status, exit                     int
	}{
		{"missing order", fixtureJSON(func(*ioriv1.EnvironmentView) {}), "db-" + strings.Repeat("c", 64), "database order not found", 200, 5},
		{"no declaration", describeTestEnvironment("absent", "private-env"), dbCatalogSource, "database order not found", 200, 5},
		{"metadata only", restrictedEnvironmentFixture(), dbCatalogSource, "readEnvironment", 200, 4},
		{"no owner", fixtureJSON(func(view *ioriv1.EnvironmentView) {
			view.DatabaseOrderTargets = nil
		}), dbCatalogSource, "no registration targets were published", 200, 1},
		{"wrong environment", fixtureJSON(func(view *ioriv1.EnvironmentView) {
			view.Environment.Id = "ien-0123456789abcdefh"
		}), dbCatalogSource, "invalid Iori environment response", 200, 1},
		{"missing environment", notFound, dbCatalogSource, "TARGET_NOT_FOUND", 404, 5},
		{"denied environment", forbidden, dbCatalogSource, "FORBIDDEN_ACTION", 403, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.RequestURI() != "/iori/v1/environments/"+dbCatalogEnv {
					t.Errorf("unexpected database catalog request %s", r.URL.RequestURI())
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			var out, diag bytes.Buffer
			args := strings.Fields("get database/" + tc.sourceID + dbCatalogEnvFlag + " -o json")
			if code := run(t.Context(), args, &out, &diag); code != tc.exit || out.Len() != 0 ||
				!strings.Contains(diag.String(), tc.diagnostic) || strings.Contains(diag.String(), "private") || calls.Load() != 1 {
				t.Errorf("exit %d, stdout %q, stderr %q, calls %d", code, &out, &diag, calls.Load())
			}
		})
	}
}

func TestLogFollowBindsTypedDatabaseBeforePolling(t *testing.T) {
	raw, err := protojson.Marshal(databaseOrderCatalogFixture())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var lookups, polls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" ||
			r.Header.Get(wirejson.RegistrationAuthorizationHeader) != "" {
			t.Error("unexpected delegated credentials during follow")
		}
		switch r.URL.Path {
		case "/iori/v1/environments/" + dbCatalogEnv:
			lookups.Add(1)
			_, _ = w.Write(raw)
		case logEnvPath + "databaseLogs":
			polls.Add(1)
			if r.URL.Query().Get("database") != "primary" || strings.Contains(r.URL.RequestURI(), dbCatalogSource) {
				t.Error("the log request did not bind the selected order")
			}
			cancel()
		default:
			t.Error("unexpected route")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	var out, diag bytes.Buffer
	run(ctx, []string{"logs", "env/" + dbCatalogEnv, "--source", "db", "--database", "database/" + dbCatalogSource, "-f"}, &out, &diag)
	if lookups.Load() != 1 || polls.Load() != 1 || !errors.Is(ctx.Err(), context.Canceled) || out.Len() != 0 {
		t.Fatalf("typed follow: lookups=%d requests=%d diagnostics=%q", lookups.Load(), polls.Load(), &diag)
	}
}
