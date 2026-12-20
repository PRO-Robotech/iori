// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Keep terminal control characters and invisible direction overrides in
// user-chosen names from rewriting an adjacent ID or another row.
func catalogCell(value string) string {
	if value == "" {
		return "-"
	}
	if strings.IndexFunc(value, func(r rune) bool { return !strconv.IsPrint(r) }) >= 0 {
		return strconv.QuoteToASCII(value)
	}
	return value
}

func catalogCreated(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return ""
	}
	return ts.AsTime().UTC().Format(time.RFC3339Nano)
}

type resourceTable struct {
	kind   string
	header []string
	rows   [][]string
}

func (table *resourceTable) add(row ...string) {
	table.rows = append(table.rows, row)
}

func (table *resourceTable) write(out io.Writer, format string) error {
	if format == "name" {
		for _, row := range table.rows {
			if _, err := fmt.Fprintf(out, "%s/%s\n", table.kind, catalogCell(row[1])); err != nil {
				return err
			}
		}
		return nil
	}
	if len(table.rows) == 0 {
		_, err := fmt.Fprintf(out, "No %ss found.\n", table.kind)
		return err
	}
	var buffer bytes.Buffer
	tw := tabwriter.NewWriter(&buffer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(table.header, "\t"))
	for _, row := range table.rows {
		for i, value := range row {
			if i > 0 {
				fmt.Fprint(tw, "\t")
			}
			fmt.Fprint(tw, catalogCell(value))
		}
		fmt.Fprintln(tw)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := buffer.WriteTo(out)
	return err
}

func writeAccountCatalog(out io.Writer, format string, accounts []ioriclient.KanameAccount) error {
	if format == "json" {
		if accounts == nil {
			accounts = []ioriclient.KanameAccount{}
		}
		return json.NewEncoder(out).Encode(struct {
			Accounts []ioriclient.KanameAccount `json:"accounts"`
		}{Accounts: accounts})
	}
	table := resourceTable{kind: "account", header: []string{"NAME", "ID"}}
	for _, a := range accounts {
		table.add(a.Name, a.ID)
	}
	return table.write(out, format)
}

func writeProjectCatalog(out io.Writer, format string, projects []ioriclient.KanameProject) error {
	if format == "json" {
		if projects == nil {
			projects = []ioriclient.KanameProject{}
		}
		return json.NewEncoder(out).Encode(struct {
			Projects []ioriclient.KanameProject `json:"projects"`
		}{Projects: projects})
	}
	table := resourceTable{kind: "project", header: []string{"NAME", "ID", "ACCOUNT"}}
	if format == "wide" {
		table.header = append(table.header, "ACCOUNT ID")
	}
	for _, p := range projects {
		account := p.AccountName
		if account == "" && format != "wide" {
			account = p.AccountID
		}
		row := []string{p.Name, p.ID, account}
		if format == "wide" {
			row = append(row, p.AccountID)
		}
		table.add(row...)
	}
	return table.write(out, format)
}

// A GET of an environment can include a write precondition, full spec and
// components. The catalog returns metadata only, even for JSON output.
func writeEnvironmentSummary(out io.Writer, view *ioriv1.EnvironmentView) error {
	raw, err := protojson.Marshal(view.GetEnvironment())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Environment json.RawMessage `json:"environment"`
		SpecState   string          `json:"specState,omitempty"`
		Revision    string          `json:"revision,omitempty"`
	}{Environment: raw, SpecState: view.GetSpecState(), Revision: catalogRevision(view)})
}

func catalogRevision(view *ioriv1.EnvironmentView) string {
	return catalogPositiveNumber(view.GetCurrent().GetRevision())
}

func catalogPositiveNumber(number int64) string {
	if number > 0 {
		return strconv.FormatInt(number, 10)
	}
	return ""
}

func writeCatalogResult(out, hints io.Writer, cmd command, result proto.Message) error {
	if cmd.output == "json" {
		if view, ok := result.(*ioriv1.EnvironmentView); ok {
			return writeEnvironmentSummary(out, view)
		}
		return writeResult(out, cmd.name, result)
	}
	table := resourceTable{header: []string{"NAME", "ID", "REGISTRATION"}}
	var next string
	wide := cmd.output == "wide"
	switch v := result.(type) {
	case *ioriv1.Application, *ioriv1.ListApplicationsResponse:
		table.kind = "app"
		var apps []*ioriv1.Application
		if list, ok := v.(*ioriv1.ListApplicationsResponse); ok {
			apps, next = list.GetApplications(), list.GetNextPageToken()
		} else {
			apps = []*ioriv1.Application{v.(*ioriv1.Application)}
		}
		if wide {
			table.header = append(table.header, "PROJECT ID", "ACCOUNT ID", "CREATED")
		}
		for _, app := range apps {
			row := []string{app.GetName(), app.GetId(), app.GetRegistration()}
			if wide {
				row = append(row, app.GetProjectId(), app.GetAccountId(), catalogCreated(app.GetCreatedAt()))
			}
			table.add(row...)
		}
	case *ioriv1.EnvironmentView, *ioriv1.ListEnvironmentsResponse:
		table.kind = "env"
		var envs []*ioriv1.Environment
		view, one := v.(*ioriv1.EnvironmentView)
		if one {
			envs = []*ioriv1.Environment{view.GetEnvironment()}
			table.header = append(table.header, "SPEC", "REVISION")
		} else {
			list := v.(*ioriv1.ListEnvironmentsResponse)
			envs, next = list.GetEnvironments(), list.GetNextPageToken()
		}
		if wide {
			table.header = append(table.header, "APP ID", "PROJECT ID", "ACCOUNT ID", "CREATED")
		}
		for _, env := range envs {
			row := []string{env.GetName(), env.GetId(), env.GetRegistration()}
			if one {
				row = append(row, view.GetSpecState(), catalogRevision(view))
			}
			if wide {
				row = append(row, env.GetApplicationId(), env.GetProjectId(), env.GetAccountId(), catalogCreated(env.GetCreatedAt()))
			}
			table.add(row...)
		}
	case *ioriv1.ListSecretsResponse, *ioriv1.ListConfigsResponse, *ioriv1.VaultItemMetadata, *ioriv1.GetConfigResponse:
		var items []*ioriv1.VaultItemMetadata
		switch data := v.(type) {
		case *ioriv1.ListSecretsResponse:
			table.kind, items, next = "secret", data.GetSecrets(), data.GetNextPageToken()
		case *ioriv1.ListConfigsResponse:
			table.kind, items, next = "config", data.GetConfigs(), data.GetNextPageToken()
		case *ioriv1.VaultItemMetadata:
			table.kind, items = data.GetKind(), []*ioriv1.VaultItemMetadata{data}
		case *ioriv1.GetConfigResponse:
			table.kind, items = "config", []*ioriv1.VaultItemMetadata{data.GetConfig()}
		}
		table.header = append(table.header, "VERSION")
		if wide {
			table.header = append(table.header, "ENV ID", "UPDATED")
		}
		for _, item := range items {
			row := []string{item.GetName(), item.GetId(), item.GetRegistration(), strconv.FormatInt(item.GetVersion(), 10)}
			if wide {
				row = append(row, item.GetAddress().GetEnvironmentId(), catalogCreated(item.GetUpdatedAt()))
			}
			table.add(row...)
		}
	case *ioriv1.ListAuditEventsResponse:
		table.kind = "audit event"
		table.header = []string{"TIME (UTC)", "ACTION", "OUTCOME", "REVISION", "OPERATION ID"}
		next = v.GetNextPageToken()
		if wide {
			table.header = append(table.header, "ASSIGNMENT", "REQUEST ID", "EVENT ID", "SUBJECT", "CLIENT")
		}
		for _, event := range v.GetAuditEvents() {
			row := []string{catalogCreated(event.GetEventAt()), event.GetAction(), event.GetOutcome(),
				catalogPositiveNumber(event.GetRevision()), event.GetOperationId()}
			if wide {
				row = append(row, catalogPositiveNumber(event.GetAssignmentGeneration()), event.GetRequestId(),
					event.GetEventId(), event.GetSubjectId(), event.GetClientId())
			}
			table.add(row...)
		}
	default:
		return fmt.Errorf("unsupported Iori catalog response")
	}
	if err := table.write(out, cmd.output); err != nil {
		return err
	}
	if next != "" {
		_, err := fmt.Fprintln(hints, "More results available. Read nextPageToken with -o json and continue with --page-token TOKEN.")
		return err
	}
	return nil
}
