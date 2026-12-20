// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const firstApplyAPIVersion = "iori.kacho.cloud/v1"

type environmentDeployment struct {
	application string
	environment string
	spec        *ioriv1.ApplicationSpec
}

type firstApplyPlan struct {
	manifest     environmentDeployment
	project      ioriclient.KanameProject
	appID        string
	operator     string
	controller   string
	journalKey   string
	confirmation string
}

var errFirstApplyConflict = errors.New("the first deployment conflicts with existing Iori state")

func flagWasSet(flags *commandFlags, name string) bool {
	var provided bool
	flags.Visit(func(f *flag.Flag) {
		provided = provided || f.Name == name
	})
	return provided
}

func parseFirstApply(cmd command, flags *commandFlags, plan bool) (command, error) {
	if cmd.specFile == "" || cmd.timeout < 0 {
		return cmd, flags.argumentError("use a manifest file and a nonnegative timeout")
	}
	for _, name := range []string{"intent-file", "if-empty", "if-revision", "write-precondition-file", "wait"} {
		if flagWasSet(flags, name) {
			return cmd, flags.argumentError("apply -f MANIFEST uses its own journals and waits for the first revision. Use --timeout")
		}
	}
	if flagWasSet(flags, "confirm-grant") {
		key, err := hex.DecodeString(cmd.firstApplyConfirmation)
		if plan || err != nil || len(key) != sha256.Size || hex.EncodeToString(key) != cmd.firstApplyConfirmation {
			return cmd, flags.argumentError("use --plan or the exact --confirm-grant value from the plan")
		}
	} else if !plan {
		return cmd, flags.argumentError("use --plan or the exact --confirm-grant value from the plan")
	}
	if !flagWasSet(flags, "o") && !flagWasSet(flags, "output") {
		cmd.output = "table"
	}
	cmd.name = "apply first"
	return cmd, flags.validateOutput(cmd.output, "table", "json")
}

func readEnvironmentDeployment(path string) (environmentDeployment, error) {
	var manifest environmentDeployment
	raw, _, err := readDeclarationJSON(path)
	if err != nil {
		return manifest, err
	}
	object, err := nativecreate.DecodeObject(raw)
	metadata, _ := object["metadata"].(map[string]any)
	manifest.application, _ = metadata["application"].(string)
	manifest.environment, _ = metadata["name"].(string)
	declaration, ok := object["spec"].(map[string]any)
	if err != nil || len(object) != 4 || object["apiVersion"] != firstApplyAPIVersion ||
		object["kind"] != "EnvironmentDeployment" || len(metadata) != 2 || !ok ||
		!spec.ValidComponentID(manifest.application) || !spec.ValidComponentID(manifest.environment) {
		return manifest, errors.New("apply -f requires an EnvironmentDeployment manifest with apiVersion iori.kacho.cloud/v1, metadata.application, metadata.name and spec")
	}
	body, err := json.Marshal(declaration)
	if err != nil {
		return manifest, errors.New("cannot read the manifest spec")
	}
	manifest.spec, err = decodeApplicationSpec(body)
	if err != nil {
		return manifest, err
	}
	if _, err := spec.NormalizeV1(manifest.spec, spec.WriteVersion(manifest.spec)); err != nil {
		return manifest, err
	}
	for _, component := range manifest.spec.GetComponents() {
		if component.GetSuspended() {
			return manifest, errors.New("a first deployment must start the workload. Remove the suspended field and preview the manifest again")
		}
	}
	return manifest, nil
}

func runFirstApply(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	manifest, err := readEnvironmentDeployment(cmd.specFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	selected, err := readSelectedContext(cmd.profile)
	if err != nil || selected.Scope.ProjectID == "" {
		fmt.Fprintln(stderr, "Select a project with context use --project project/ID. Find its ID with get projects -o name.")
		return 2
	}
	if cmd.timeout == 0 {
		cmd.timeout = cliwait.DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, cmd.timeout)
	defer cancel()
	ctx = context.WithValue(ctx, profileContextKey{}, selected)
	ctx = context.WithValue(ctx, registrationAccountKey{}, selected.Scope.AccountID)
	session, code, err := profileClient(ctx, cmd.profile, boundWithRegistration)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	if err := checkCredentialAccount(ctx, session.activeAccount, "Iori"); err != nil {
		return firstApplyError(ctx, stderr, "checking the selected login", ioriclient.ResponseMeta{}, err, "Check the account with auth status and sign in to the selected account.")
	}
	ctx = context.WithValue(ctx, specMutationAccountKey{}, session.activeAccount)
	catalog, err := readProjectCatalog(ctx, cmd.profile, selected.Scope.AccountID)
	if err != nil {
		return firstApplyError(ctx, stderr, "reading the selected project", ioriclient.ResponseMeta{}, catalogLoginHint(cmd.profile, err), "")
	}
	defer catalog.kaname.CloseIdleConnections()
	plan, meta, err := prepareFirstApply(ctx, selected, session, catalog, manifest)
	if err != nil {
		return firstApplyError(ctx, stderr, "preparing the deployment", meta, err, "")
	}
	if cmd.firstApplyConfirmation == "" {
		if err := plan.write(stdout, cmd); err != nil {
			fmt.Fprintln(stderr, "Cannot write the deployment plan.")
			return 1
		}
		return 0
	}
	if cmd.firstApplyConfirmation != plan.confirmation {
		fmt.Fprintln(stderr, "The confirmation is for a different manifest, context, user or controller. Run apply -f MANIFEST --plan again.")
		return 6
	}
	return executeFirstApply(ctx, session, catalog, plan, cmd, stdout, stderr)
}

func prepareFirstApply(ctx context.Context, selected selectedContext, session profileSession, catalog *projectCatalog,
	manifest environmentDeployment,
) (firstApplyPlan, ioriclient.ResponseMeta, error) {
	var plan firstApplyPlan
	if catalog.actor != session.actor || !selected.matchesProfile(selected.Profile, catalog.primary) {
		return plan, ioriclient.ResponseMeta{}, cliintent.ErrIdentityMismatch
	}
	for _, project := range catalog.projects {
		if project.ID == selected.Scope.ProjectID && project.AccountID == selected.Scope.AccountID {
			plan.project = project
			break
		}
	}
	if plan.project.ID == "" {
		return plan, ioriclient.ResponseMeta{}, errors.New("the selected project is outside the current user's catalog. Check get projects -o name")
	}
	accounts := catalog.primary.Registration.GrantAccounts
	if !accounts.Valid() || session.nativeRegistration == nil || session.nativeRegistration.recoveryProfile == nil ||
		session.nativeRegistration.unavailable != nil {
		return plan, ioriclient.ResponseMeta{}, errors.New("the installed Iori registration profile or controller grant target is unavailable. Check the installed profile and auth status")
	}
	app, meta, err := findFirstApplyApplication(ctx, session.client, plan.project, manifest.application)
	if err != nil {
		return plan, meta, err
	}
	body, err := ioriclient.EncodeSpec(manifest.spec)
	if err != nil {
		return plan, meta, err
	}
	plan.manifest = manifest
	plan.appID = app.GetId()
	plan.operator = catalog.userID
	plan.controller = accounts.ControllerID
	plan.journalKey = firstApplyDigest("iori-environment-deployment-v1", selected.Profile, session.client.Origin(),
		session.actor.SubjectID, session.actor.ClientID, plan.project.AccountID, plan.project.ID, plan.appID,
		manifest.environment, plan.controller, session.nativeRegistration.recoveryDigest(false))
	plan.confirmation = firstApplyDigest(plan.journalKey, string(body))
	return plan, meta, nil
}

func firstApplyDigest(fields ...string) string {
	body, _ := json.Marshal(fields)
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func findFirstApplyApplication(ctx context.Context, client *ioriclient.Client, project ioriclient.KanameProject,
	name string,
) (*ioriv1.Application, ioriclient.ResponseMeta, error) {
	var app *ioriv1.Application
	var page ioriclient.CatalogPage
	var meta ioriclient.ResponseMeta
	seen := make(map[string]bool)
	for range 100 {
		result, response, err := client.ListApplications(ctx, project.ID, page)
		meta = response
		if err != nil {
			return nil, meta, err
		}
		for _, found := range result.GetApplications() {
			if found.GetName() != name {
				continue
			}
			if found.GetAccountId() != project.AccountID || app != nil {
				return nil, meta, fmt.Errorf("%w. Check get apps in the selected project", errFirstApplyConflict)
			}
			app = found
		}
		if result.GetNextPageToken() == "" {
			if app.GetRegistration() != "confirmed" {
				return nil, meta, errors.New("the manifest application must be visible and confirmed. Check get apps in the selected project")
			}
			return app, meta, nil
		}
		if seen[result.GetNextPageToken()] {
			break
		}
		seen[result.GetNextPageToken()] = true
		page.Token = result.NextPageToken
	}
	return nil, meta, errors.New("cannot establish a unique application from the authorized catalog")
}

func (p firstApplyPlan) repeatCommand(cmd command) string {
	file := "MANIFEST"
	if profileName.MatchString(cmd.specFile) {
		file = cmd.specFile
	}
	command := fmt.Sprintf("apply -f %s --confirm-grant %s", file, p.confirmation)
	if cmd.profile != "default" {
		command += " --profile " + cmd.profile
	}
	return command
}

func (p firstApplyPlan) write(out io.Writer, cmd command) error {
	type component struct {
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Replicas int32  `json:"replicas,omitempty"`
	}
	components := make([]component, 0, len(p.manifest.spec.GetComponents()))
	for _, item := range p.manifest.spec.GetComponents() {
		components = append(components, component{item.GetComponentId(), item.GetKind(), item.GetReplicas()})
	}
	if cmd.output == "json" {
		return json.NewEncoder(out).Encode(struct {
			Account      string      `json:"accountId"`
			Project      string      `json:"projectId"`
			Application  string      `json:"applicationId"`
			Environment  string      `json:"newEnvironment"`
			Operator     string      `json:"environmentOperatorUserId"`
			Controller   string      `json:"environmentControllerServiceAccountId"`
			Components   []component `json:"components"`
			Confirmation string      `json:"confirmGrant"`
		}{p.project.AccountID, p.project.ID, p.appID, p.manifest.environment, p.operator, p.controller, components, p.confirmation})
	}
	if _, err := fmt.Fprintf(out, "Create environment %s in app/%s (%s), project/%s, account/%s.\n",
		p.manifest.environment, p.appID, p.manifest.application, p.project.ID, p.project.AccountID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Grant iori.operator to user/%s and iori.controller to service-account/%s on that environment.\nConfirm registration, request controller generation 1 and deploy revision 1.\n", p.operator, p.controller); err != nil {
		return err
	}
	table := resourceTable{header: []string{"COMPONENT", "KIND", "REPLICAS"}}
	for _, item := range components {
		replicas := ""
		if item.Replicas > 0 {
			replicas = fmt.Sprint(item.Replicas)
		}
		table.add(item.Name, item.Kind, replicas)
	}
	if err := table.write(out, "table"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(out, "Confirm the plan with the following command.\n"+p.repeatCommand(cmd))
	return err
}

func firstApplyError(ctx context.Context, stderr io.Writer, stage string, meta ioriclient.ResponseMeta, err error, hint string) int {
	fmt.Fprintf(stderr, "First apply stopped while %s.\n", stage)
	writeRequestError(stderr, meta, err)
	if hint != "" {
		fmt.Fprintln(stderr, hint)
	}
	if ctx.Err() != nil {
		return cliwait.ExitCode(ctx.Err())
	}
	if errors.Is(err, errFirstApplyConflict) || errors.Is(err, ioriclient.ErrProjectGrantConflict) {
		return 6
	}
	var account *credentialAccountMismatch
	if errors.As(err, &account) {
		return 3
	}
	return mutationExitCode(err)
}
