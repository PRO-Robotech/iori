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
	"strconv"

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
	source       cliintent.Source
	project      ioriclient.KanameProject
	appID        string
	operator     string
	controller   string
	journalKey   string
	confirmation string
}

var errFirstApplyConflict = errors.New("the first deployment conflicts with existing Iori state")

func isInitialOrdinaryJob(declaration *ioriv1.ApplicationSpec) bool {
	components := declaration.GetComponents()
	return declaration.GetSchemaVersion() == "1" && len(declaration.GetDatabaseRequests()) == 0 &&
		len(components) == 1 && components[0].GetKind() == "job" && components[0].GetDatabaseMigration() == nil
}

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
	if err := validateFirstDeploymentConfirmation(flags, plan, cmd.firstApplyConfirmation); err != nil {
		return cmd, err
	}
	if !flagWasSet(flags, "o") && !flagWasSet(flags, "output") {
		cmd.output = "table"
	}
	cmd.name = "apply first"
	return cmd, flags.validateOutput(cmd.output, "table", "json")
}

func validateFirstDeploymentConfirmation(flags *commandFlags, plan bool, confirmation string) error {
	if plan && !flagWasSet(flags, "confirm-grant") {
		return nil
	}
	key, err := hex.DecodeString(confirmation)
	if plan || err != nil || len(key) != sha256.Size || hex.EncodeToString(key) != confirmation {
		return flags.argumentError("use --plan or the exact --confirm-grant value from the plan")
	}
	return nil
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
		if component.GetDatabaseMigration() != nil {
			return manifest, errors.New("databaseMigration needs a separate approval. Save the Job in a confirmed environment with apply env/ID -f FILE --if-empty, request the first assignment with --expected-spec-revision 1, then preview and approve the migration")
		}
		if component.GetSuspended() {
			return manifest, errors.New("a first deployment must start the workload. Remove the suspended field and preview the manifest again")
		}
	}
	return manifest, nil
}

func runFirstDeployment(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	var manifest environmentDeployment
	if cmd.name == "apply first" {
		var err error
		manifest, err = readEnvironmentDeployment(cmd.specFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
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
	if cmd.name == "copy first" && copyUsesContext(cmd.copy) {
		if meta, err := resolveContextCopy(ctx, session.client, selected.Scope, &cmd); err != nil {
			return reportContextNameError(stderr, meta, err)
		}
	}
	catalog, err := readProjectCatalog(ctx, cmd.profile, selected.Scope.AccountID)
	if err != nil {
		return firstApplyError(ctx, stderr, "reading the selected project", ioriclient.ResponseMeta{}, catalogLoginHint(cmd.profile, err), "")
	}
	defer catalog.kaname.CloseIdleConnections()
	plan, meta, err := prepareFirstApply(ctx, selected, session, catalog, cmd, manifest)
	if err != nil {
		hint := ""
		if cmd.name == "copy first" && (ioriclient.ExitCode(err) == 4 || ioriclient.ExitCode(err) == 5) {
			hint = fmt.Sprintf("Check the source with get revisions --env env/%s and the destination with get app/%s.",
				cmd.copy.sourceEnv, cmd.reservation.Input().ApplicationID)
		}
		return firstApplyError(ctx, stderr, "preparing the deployment", meta, err, hint)
	}
	if cmd.firstApplyConfirmation == "" {
		if err := plan.write(stdout, cmd); err != nil {
			fmt.Fprintln(stderr, "Cannot write the deployment plan.")
			return 1
		}
		return 0
	}
	if cmd.firstApplyConfirmation != plan.confirmation {
		if plan.source.Copy != nil {
			fmt.Fprintln(stderr, "The confirmation differs from the current source, destination or copy choices. Preview this copy again.")
			fmt.Fprintln(stderr, plan.copyCommand(cmd, false))
		} else {
			fmt.Fprintln(stderr, "The confirmation is for a different manifest, context, user or controller. Run apply -f MANIFEST --plan again.")
		}
		return 6
	}
	return executeFirstApply(ctx, session, catalog, plan, cmd, stdout, stderr)
}

func prepareFirstApply(ctx context.Context, selected selectedContext, session profileSession, catalog *projectCatalog,
	cmd command, manifest environmentDeployment,
) (firstApplyPlan, ioriclient.ResponseMeta, error) {
	var plan firstApplyPlan
	project, accounts, err := deploymentProject(selected, session, catalog)
	if err != nil {
		return plan, ioriclient.ResponseMeta{}, err
	}
	plan.project = project
	var app *ioriv1.Application
	var meta ioriclient.ResponseMeta
	if cmd.name == "copy first" {
		app, meta, err = session.client.GetApplication(ctx, cmd.reservation.Input().ApplicationID)
	} else {
		app, meta, err = findFirstApplyApplication(ctx, session.client, plan.project, manifest.application)
	}
	if err != nil {
		return plan, meta, err
	}
	if app.GetRegistration() != "confirmed" || app.GetAccountId() != plan.project.AccountID || app.GetProjectId() != plan.project.ID {
		return plan, meta, fmt.Errorf("%w. Select the destination application's project and check get apps", errFirstApplyConflict)
	}
	if cmd.name == "copy first" {
		manifest, plan.source, meta, err = prepareFirstCopy(ctx, session.client, cmd, app)
		if err != nil {
			return plan, meta, err
		}
	} else {
		plan.source = cliintent.Source{SpecPath: cmd.specFile, EnvironmentDeployment: true}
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
	if from := plan.source.Copy; from != nil {
		address := from.Address
		plan.journalKey = firstApplyDigest("iori-copy-environment-v1", plan.journalKey, address.AccountID, address.ProjectID,
			address.ApplicationID, address.EnvironmentID, strconv.FormatInt(from.Revision, 10), from.Digest)
		plan.confirmation = firstApplyDigest(plan.journalKey, string(body), strconv.FormatBool(from.ReuseImage), strconv.FormatBool(from.CopyCommand))
	}
	return plan, meta, nil
}

func deploymentProject(selected selectedContext, session profileSession, catalog *projectCatalog,
) (ioriclient.KanameProject, ioriclient.ProjectGrantAccounts, error) {
	var accounts ioriclient.ProjectGrantAccounts
	if catalog.actor != session.actor || !selected.matchesProfile(selected.Profile, catalog.primary) {
		return ioriclient.KanameProject{}, accounts, cliintent.ErrIdentityMismatch
	}
	if catalog.primary.Registration != nil {
		accounts = catalog.primary.Registration.GrantAccounts
	}
	if !accounts.Valid() || session.nativeRegistration == nil || session.nativeRegistration.recoveryProfile == nil ||
		session.nativeRegistration.unavailable != nil {
		return ioriclient.KanameProject{}, accounts, errors.New("the installed Iori registration profile or controller grant target is unavailable. Check the installed profile and auth status")
	}
	for _, project := range catalog.projects {
		if project.ID == selected.Scope.ProjectID && project.AccountID == selected.Scope.AccountID {
			return project, accounts, nil
		}
	}
	return ioriclient.KanameProject{}, accounts, errors.New("the selected project is outside the current user's catalog. Check get projects -o name")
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
	if p.source.Copy != nil {
		return p.copyCommand(cmd, true)
	}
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
		Image    string `json:"image,omitempty"`
	}
	components := make([]component, 0, len(p.manifest.spec.GetComponents()))
	for _, item := range p.manifest.spec.GetComponents() {
		itemPreview := component{Name: item.GetComponentId(), Kind: item.GetKind(), Replicas: item.GetReplicas()}
		if p.source.Copy != nil {
			itemPreview.Image = item.GetImage()
		}
		components = append(components, itemPreview)
	}
	if cmd.output == "json" {
		return json.NewEncoder(out).Encode(struct {
			Account      string                `json:"accountId"`
			Project      string                `json:"projectId"`
			Application  string                `json:"applicationId"`
			Environment  string                `json:"newEnvironment"`
			Operator     string                `json:"environmentOperatorUserId"`
			Controller   string                `json:"environmentControllerServiceAccountId"`
			Components   []component           `json:"components"`
			CopySource   *cliintent.CopySource `json:"copySource,omitempty"`
			Confirmation string                `json:"confirmGrant"`
		}{p.project.AccountID, p.project.ID, p.appID, p.manifest.environment, p.operator, p.controller, components, p.source.Copy, p.confirmation})
	}
	if from := p.source.Copy; from != nil {
		if _, err := fmt.Fprintf(out, "Copy env/%s revision %d (%s) from app/%s in project/%s.\n",
			from.Address.EnvironmentID, from.Revision, from.Digest, from.Address.ApplicationID, from.Address.ProjectID); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "Create environment %s in app/%s (%s), project/%s, account/%s.\n",
		p.manifest.environment, p.appID, p.manifest.application, p.project.ID, p.project.AccountID); err != nil {
		return err
	}
	steps := "Confirm registration, request controller generation 1 and deploy revision 1."
	if isInitialOrdinaryJob(p.manifest.spec) {
		steps = "Confirm registration, save Job revision 1, request controller generation 1 and wait for Ready."
	}
	if _, err := fmt.Fprintf(out, "Grant iori.operator to user/%s and iori.controller to service-account/%s on that environment.\n%s\n", p.operator, p.controller, steps); err != nil {
		return err
	}
	table := resourceTable{header: []string{"COMPONENT", "KIND", "REPLICAS"}}
	if p.source.Copy != nil {
		table.header = append(table.header, "IMAGE")
	}
	for _, item := range components {
		replicas := ""
		if item.Replicas > 0 {
			replicas = fmt.Sprint(item.Replicas)
		}
		if p.source.Copy != nil {
			table.add(item.Name, item.Kind, replicas, item.Image)
		} else {
			table.add(item.Name, item.Kind, replicas)
		}
	}
	if err := table.write(out, "table"); err != nil {
		return err
	}
	_, err := fmt.Fprintln(out, "Confirm the plan with the following command.\n"+p.repeatCommand(cmd))
	return err
}

func firstApplyError(ctx context.Context, stderr io.Writer, stage string, meta ioriclient.ResponseMeta, err error, hint string) int {
	return deploymentFlowError(ctx, stderr, "First deployment", stage, meta, err, hint)
}

func deploymentFlowError(ctx context.Context, stderr io.Writer, flow, stage string, meta ioriclient.ResponseMeta, err error, hint string) int {
	fmt.Fprintf(stderr, "%s stopped while %s.\n", flow, stage)
	writeRequestError(stderr, meta, err)
	if hint != "" {
		fmt.Fprintln(stderr, hint)
	}
	if ctx.Err() != nil {
		return cliwait.ExitCode(ctx.Err())
	}
	if errors.Is(err, ioriclient.ErrProjectGrantConflict) {
		return 6
	}
	var account *credentialAccountMismatch
	if errors.As(err, &account) {
		return 3
	}
	return mutationExitCode(err)
}
