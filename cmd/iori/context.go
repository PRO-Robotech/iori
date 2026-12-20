// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

type contextScope struct {
	AccountID string `json:"accountId,omitempty"`
	ProjectID string `json:"projectId,omitempty"`
}

type selectedContext struct {
	Profile      string          `json:"profile"`
	Scope        contextScope    `json:"scope"`
	Actor        cliintent.Actor `json:"actor"`
	APIOrigin    string          `json:"apiOrigin"`
	PortalOrigin string          `json:"portalOrigin"`
	Issuer       string          `json:"issuer"`
	Audience     string          `json:"audience"`
}

type profileContextKey struct{}

func parseContextCommand(cmd *command, flags *commandFlags, args []string) (command, error) {
	if cmd.name == "context use" {
		singleStringFlag(flags, "account", &cmd.contextScope.AccountID)
		singleStringFlag(flags, "project", &cmd.contextScope.ProjectID)
	}
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if !profileName.MatchString(cmd.profile) {
		return *cmd, flags.argumentError("invalid Iori profile name")
	}
	if cmd.name == "context use" {
		scope := &cmd.contextScope
		scope.AccountID = resourceArgument("account", scope.AccountID)
		scope.ProjectID = resourceArgument("project", scope.ProjectID)
		if (scope.AccountID == "" && scope.ProjectID == "") ||
			(scope.AccountID != "" && !ids.IsValid(scope.AccountID, "acc")) ||
			(scope.ProjectID != "" && !ids.IsValid(scope.ProjectID, "prj")) {
			return *cmd, flags.argumentError("select an exact account/ID or project/ID. Find the IDs with iori get accounts -o name and iori get projects -o name")
		}
	}
	if cmd.name == "context clear" {
		return *cmd, flags.validateOutput(cmd.output, "table", "json")
	}
	return *cmd, flags.validateOutput(cmd.output, "table", "name", "json")
}

func runContextCommand(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	var scope contextScope
	switch cmd.name {
	case "context use":
		selected, err := verifyContextSelection(ctx, cmd)
		if err != nil {
			return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
		}
		raw, err := json.Marshal(selected)
		if err == nil {
			err = saveSelectedContext(cmd.profile, raw)
		}
		if err != nil {
			fmt.Fprintln(stderr, "Cannot save the private Iori context.")
			return 2
		}
		scope = selected.Scope
	case "context current":
		selected, err := readSelectedContext(cmd.profile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		ctx = context.WithValue(ctx, profileContextKey{}, selected)
		session, code, err := profileClient(ctx, cmd.profile, boundReads)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return code
		}
		session.client.CloseIdleConnections()
		scope = selected.Scope
	case "context clear":
		if err := saveSelectedContext(cmd.profile, []byte("{}")); err != nil {
			fmt.Fprintln(stderr, "Cannot clear the private Iori context.")
			return 2
		}
	}
	if err := writeSelectedContext(stdout, cmd.profile, cmd.output, scope); err != nil {
		fmt.Fprintln(stderr, "Cannot write the Iori context.")
		return 1
	}
	return 0
}

func verifyContextSelection(ctx context.Context, cmd command) (selectedContext, error) {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return selectedContext{}, err
	}
	defer catalog.kaname.CloseIdleConnections()
	api, portal, err := profileOrigins(catalog.primary.APIURL, catalog.primary.PortalURL)
	if err != nil {
		return selectedContext{}, err
	}
	scope, err := catalog.confirmContextScope(ctx, cmd.contextScope)
	if err != nil {
		return selectedContext{}, err
	}
	return selectedContext{
		Profile: cmd.profile, Scope: scope, Actor: catalog.actor,
		APIOrigin: api, PortalOrigin: portal, Issuer: catalog.primary.Issuer, Audience: catalog.primary.Audience,
	}, nil
}

func (c *projectCatalog) confirmContextScope(ctx context.Context, scope contextScope) (contextScope, error) {
	subject := "user:" + c.userID
	if scope.ProjectID != "" {
		projects, err := c.kaname.ListKanameProjects(ctx, subject, scope.AccountID)
		if err != nil {
			return contextScope{}, err
		}
		for _, project := range projects {
			if project.ID == scope.ProjectID && (scope.AccountID == "" || scope.AccountID == project.AccountID) {
				return contextScope{AccountID: project.AccountID, ProjectID: project.ID}, nil
			}
		}
		return contextScope{}, errors.New("the selected project is unavailable in that scope. Check iori get projects -o wide")
	}
	accounts, err := c.kaname.ListKanameAccounts(ctx, subject)
	if err != nil {
		return contextScope{}, err
	}
	for _, account := range accounts {
		if account.ID == scope.AccountID {
			return scope, nil
		}
	}
	return contextScope{}, errors.New("the selected account is unavailable. Check iori get accounts -o name")
}

func selectedContextPath(name string) (string, error) {
	if !profileName.MatchString(name) {
		return "", errors.New("invalid Iori profile name")
	}
	directory, err := ioriStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "contexts", name+".json"), nil
}

func readSelectedContext(name string) (selectedContext, error) {
	var selected selectedContext
	path, err := selectedContextPath(name)
	if err != nil {
		return selected, err
	}
	raw, err := trustedfile.Read(path, 4096, true)
	if err != nil || bytes.Equal(raw, []byte("{}")) {
		return selected, fmt.Errorf("no readable Iori context for profile %s. Use iori context use --project project/ID --profile %s or pass --project to iori get apps", name, name)
	}
	if json.Unmarshal(raw, &selected) != nil || selected.Profile != name || !ids.IsValid(selected.Scope.AccountID, "acc") ||
		(selected.Scope.ProjectID != "" && !ids.IsValid(selected.Scope.ProjectID, "prj")) {
		return selectedContext{}, errors.New("invalid Iori context. Select a new context with iori context use")
	}
	canonical, err := json.Marshal(selected)
	if err != nil || !bytes.Equal(raw, canonical) {
		return selectedContext{}, errors.New("invalid Iori context. Select a new context with iori context use")
	}
	return selected, nil
}

func saveSelectedContext(name string, raw []byte) error {
	path, err := selectedContextPath(name)
	if err != nil {
		return err
	}
	return trustedfile.WritePrivate(path, raw)
}

func (s selectedContext) matchesProfile(name string, p profile) bool {
	api, portal, err := profileOrigins(p.APIURL, p.PortalURL)
	return err == nil && s.Profile == name && s.APIOrigin == api && s.PortalOrigin == portal && s.Issuer == p.Issuer &&
		s.Audience == p.Audience && s.Actor.ClientID == p.PortalClientID
}

func contextLoginError(name string) error {
	return fmt.Errorf("the saved context requires its original Iori browser user and trusted profile. Run iori auth login --profile %s as that user, or select a new context", name)
}

func writeSelectedContext(out io.Writer, name, format string, scope contextScope) error {
	switch format {
	case "json":
		return json.NewEncoder(out).Encode(struct {
			Profile string `json:"profile"`
			contextScope
		}{name, scope})
	case "name":
		if _, err := fmt.Fprintln(out, "account/"+scope.AccountID); err != nil {
			return err
		}
		if scope.ProjectID != "" {
			_, err := fmt.Fprintln(out, "project/"+scope.ProjectID)
			return err
		}
		return nil
	}
	if scope.AccountID == "" {
		_, err := fmt.Fprintf(out, "Context cleared for profile %s.\n", name)
		return err
	}
	_, err := fmt.Fprintf(out, "PROFILE\tACCOUNT\tPROJECT\n%s\t%s\t%s\n", name, scope.AccountID, scope.ProjectID)
	return err
}
