// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const adminProjectUsage = `Usage in iori admin console:
  project list
  project create --account ACCOUNT_ID --name NAME [--intent-file PATH] [-o table|name|json]
  project status --operation IOP_ID [-o table|json]
  project grant --project PROJECT_ID --confirm PROJECT_ID [--reservation APP_OPERATION_ID]
  project grant --project PROJECT_ID --confirm PROJECT_ID --reservation ENV_OPERATION_ID --app APP_ID
  project grant --project PROJECT_ID --plan [--reservation OPERATION_ID [--app APP_ID]]
  project grant --project PROJECT_ID --confirm PROJECT_ID --resume ROLE/SUBJECT_ID [--reservation OPERATION_ID [--app APP_ID]]

Use project grant to prepare the registration service account and controller, and to grant reservation access for the app or environment.
To give a colleague project visibility, use grant create --help.
Use --plan to check the package. Use --resume only for a step you know was never submitted.`

const (
	adminProjectViewerRole         = ioriclient.ProjectGrantViewerRole
	adminProjectOperatorRole       = ioriclient.ProjectGrantOperatorRole
	adminProjectControllerRole     = ioriclient.ProjectGrantControllerRole
	adminProjectImageUserRole      = ioriclient.ProjectGrantImageUserRole
	adminProjectImagePublisherRole = ioriclient.ProjectGrantImagePublisherRole
)

type adminProjectOptions struct {
	grant       bool
	plan        bool
	resume      string
	project     string
	reservation string
	application string
}

func parseAdminProject(args []string) (adminProjectOptions, error) {
	var options adminProjectOptions
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return options, flag.ErrHelp
	}
	if args[0] != "grant" && args[0] != "list" {
		return options, errors.New("use project list or project grant")
	}
	flags := newCommandFlags("project " + args[0])
	flags.help = "project " + args[0] + " --help in the admin console"
	var confirm string
	if args[0] == "grant" {
		options.grant = true
		flags.StringVar(&options.project, "project", "", "exact Kaname Project ID")
		flags.StringVar(&confirm, "confirm", "", "repeat the exact Project ID to confirm the grant")
		flags.BoolVar(&options.plan, "plan", false, "show the expected grant package and visible exact bindings")
		flags.Func("resume", "submit one exact grant step known to be unsubmitted", func(value string) error {
			if options.resume != "" || !validAdminProjectGrantStep(value) {
				return errors.New("expected one grant role and subject from the project grant plan")
			}
			options.resume = value
			return nil
		})
		flags.Func("reservation", "exact Iori reservation operation", func(value string) error {
			if !ids.IsValid(value, "ior") {
				return errors.New("expected a canonical Iori operation ID")
			}
			options.reservation = value
			return nil
		})
		flags.Func("app", "exact parent Application ID for an Environment reservation", func(value string) error {
			value = resourceArgument("app", value)
			if _, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ApplicationID: value}); err != nil {
				return errors.New("expected a canonical Iori application ID")
			}
			options.application = value
			return nil
		})
	}
	if err := flags.parse(args[1:]); err != nil {
		return options, err
	}
	if options.plan && options.resume != "" {
		return options, errors.New("use --plan to inspect or --resume to submit one known unsubmitted step")
	}
	if options.grant {
		options.project = resourceArgument("project", options.project)
		confirm = resourceArgument("project", confirm)
		if !ids.IsValid(options.project, "prj") {
			return options, errors.New("expected a canonical Project ID in --project")
		}
		if (!options.plan || confirm != "") && confirm != options.project {
			return options, errors.New("repeat the same canonical Project ID in --project and --confirm")
		}
	}
	if options.application != "" && options.reservation == "" {
		return options, errors.New("--app requires an Environment operation ID in --reservation")
	}
	return options, nil
}

func runAdminProject(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	options, err := parseAdminProject(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, adminProjectUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := executeAdminProject(ctx, options, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, ioriclient.ErrProjectGrantConflict) {
			return 6
		}
		return ioriclient.ExitCode(err)
	}
	return 0
}

func executeAdminProject(ctx context.Context, options adminProjectOptions, stdout, stderr io.Writer) error {
	name := os.Getenv("IORI_PROFILE")
	if name == "" {
		name = "default"
	}
	catalog, err := readProjectCatalog(ctx, name, "")
	if errors.Is(err, errProjectCatalogFileMode) {
		return errors.New("project commands require the console's browser login and registration login")
	}
	if err != nil {
		return err
	}
	defer catalog.kaname.CloseIdleConnections()
	projects := catalog.projects
	if !options.grant {
		return json.NewEncoder(stdout).Encode(struct {
			Projects []ioriclient.KanameProject `json:"projects"`
		}{Projects: projects})
	}
	index := slices.IndexFunc(projects, func(project ioriclient.KanameProject) bool { return project.ID == options.project })
	if index < 0 {
		return errors.New("the selected Project is outside the current user's project catalog")
	}
	reader, controller := os.Getenv("IORI_ADMIN_READER_ID"), os.Getenv("IORI_ADMIN_CONTROLLER_ID")
	if !ids.IsValid(reader, "sva") || !ids.IsValid(controller, "sva") || reader == controller {
		return errors.New("the installed registration reader and controller IDs are unavailable")
	}
	project := projects[index]
	grants := adminProjectReadGrants(project.ID, reader, controller)
	if options.reservation != "" {
		reservationGrants, err := adminProjectReservationGrants(ctx, catalog.primary, catalog.primaryCredentials,
			catalog.userID, project, options.reservation, options.application, controller)
		if err != nil {
			return err
		}
		grants = reservationGrants
	}
	state, err := ioriStateDir()
	if err != nil {
		return err
	}
	subject := "user:" + catalog.userID
	if options.plan || options.resume != "" {
		return recoverAdminProjectGrants(ctx, catalog.kaname, catalog.registrationOrigin, state, subject, options, grants, stdout, stderr)
	}
	return applyAdminProjectGrants(ctx, catalog.kaname, catalog.registrationOrigin, state, subject, grants, stdout, stderr)
}

func adminProjectReadGrants(project, reader, controller string) []ioriclient.KanameProjectGrant {
	target := &iamv1.ResourceRef{Type: "iam.project", Id: project}
	return []ioriclient.KanameProjectGrant{
		{ProjectID: project, RoleID: adminProjectViewerRole, Subject: adminProjectServiceAccount(reader), Targets: []*iamv1.ResourceRef{target}},
		{ProjectID: project, RoleID: adminProjectViewerRole, Subject: adminProjectServiceAccount(controller), Targets: []*iamv1.ResourceRef{target}},
	}
}

func adminProjectReservationGrants(ctx context.Context, primary profile, credentials ioriclient.CredentialProvider,
	userID string, project ioriclient.KanameProject, reservation, application, controller string,
) ([]ioriclient.KanameProjectGrant, error) {
	input := ioriclient.ReservationInput{ProjectID: project.ID}
	if application != "" {
		input = ioriclient.ReservationInput{ApplicationID: application}
	}
	expected, err := primary.grantRecoveryDigest(application == "")
	if err != nil {
		return nil, err
	}
	input.RecoveryProfile = expected
	write, err := ioriclient.PrepareReservation(input)
	if err != nil {
		return nil, err
	}
	client, err := ioriclient.New(ioriclient.Config{Origin: primary.APIURL, CAFile: primary.CAFile, Credentials: credentials})
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	operation, _, err := client.GetOperation(ctx, reservation)
	if err != nil {
		return nil, err
	}
	address, err := write.DecodeReceipt(operation, "user:"+userID)
	if err != nil || address.GetAccountId() != project.AccountID || address.GetProjectId() != project.ID {
		return nil, errors.New("the Iori reservation does not match this user, Project, parent or registration profile. Check the reservation ID and auth status, then use the original profile")
	}
	if application == "" {
		return adminProjectApplicationGrants(project.ID, address.GetApplicationId(), address.GetEnvironmentId(), userID, controller), nil
	}
	return adminProjectEnvironmentGrants(project.ID, address.GetEnvironmentId(), userID, controller), nil
}

func adminProjectApplicationGrants(project, application, environment, user, controller string) []ioriclient.KanameProjectGrant {
	grants := adminProjectEnvironmentGrants(project, environment, user, controller)
	app := &iamv1.ResourceRef{Type: "iori.application", Id: application}
	grants[0].Targets = append([]*iamv1.ResourceRef{app}, grants[0].Targets...)
	return append(grants,
		ioriclient.KanameProjectGrant{
			ProjectID: project, RoleID: adminProjectImageUserRole, Subject: grants[0].Subject, Targets: []*iamv1.ResourceRef{app},
		},
		ioriclient.KanameProjectGrant{
			ProjectID: project, RoleID: adminProjectImagePublisherRole, Subject: grants[0].Subject, Targets: []*iamv1.ResourceRef{app},
		},
	)
}

func adminProjectEnvironmentGrants(project, environment, user, controller string) []ioriclient.KanameProjectGrant {
	target := &iamv1.ResourceRef{Type: "iori.environment", Id: environment}
	return []ioriclient.KanameProjectGrant{
		{ProjectID: project, RoleID: adminProjectOperatorRole, Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: user}, Targets: []*iamv1.ResourceRef{target}},
		{ProjectID: project, RoleID: adminProjectControllerRole, Subject: adminProjectServiceAccount(controller), Targets: []*iamv1.ResourceRef{target}},
	}
}

func adminProjectServiceAccount(id string) *iamv1.Subject {
	return &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: id}
}
