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
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const adminProjectUsage = `Usage in iori admin console:
  project list
  project grant --project PROJECT_ID --confirm PROJECT_ID [--reservation APP_OPERATION_ID]
  project grant --project PROJECT_ID --confirm PROJECT_ID --reservation ENV_OPERATION_ID --app APP_ID`

const (
	adminProjectViewerRole         = "rol7ad445624b1d0e9a1"
	adminProjectOperatorRole       = "role02c272c55c094e54"
	adminProjectControllerRole     = "rol862867c9af78ae1ff"
	adminProjectImageUserRole      = "rol125f4a663a1b4206d"
	adminProjectImagePublisherRole = "role154357b4cfd85be9"
)

type adminProjectOptions struct {
	grant       bool
	project     string
	reservation string
	application string
}

func parseAdminProject(args []string) (adminProjectOptions, error) {
	var options adminProjectOptions
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return options, flag.ErrHelp
	}
	flags := flag.NewFlagSet("project "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var confirm string
	if args[0] == "grant" {
		options.grant = true
		flags.StringVar(&options.project, "project", "", "exact Kaname Project ID")
		flags.StringVar(&confirm, "confirm", "", "repeat the exact Project ID to confirm the grant")
		flags.Func("reservation", "exact Iori reservation operation", func(value string) error {
			if !ids.IsValid(value, "ior") {
				return errors.New("expected a canonical Iori operation ID")
			}
			options.reservation = value
			return nil
		})
		flags.Func("app", "exact parent Application ID for an Environment reservation", func(value string) error {
			if _, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ApplicationID: value}); err != nil {
				return errors.New("expected a canonical Iori application ID")
			}
			options.application = value
			return nil
		})
	} else if args[0] != "list" {
		return options, errors.New("use project list or project grant")
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return options, err
	} else if err != nil || flags.NArg() != 0 {
		return options, errors.New("invalid project arguments")
	}
	if options.grant && (!ids.IsValid(options.project, "prj") || confirm != options.project) {
		return options, errors.New("repeat the same canonical Project ID in --project and --confirm")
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
	if _, file := os.LookupEnv("IORI_TOKEN_FILE"); file || vaultFileMode() {
		return errors.New("project commands require the console's browser login and registration login")
	}
	name := os.Getenv("IORI_PROFILE")
	if name == "" {
		name = "default"
	}
	path, err := profilePath(name)
	if err != nil {
		return err
	}
	primary, err := loadProfile(path)
	if err != nil {
		return err
	}
	native, err := primary.registrationLoginProfile()
	if err != nil {
		return err
	}
	verifier, err := primary.verifier()
	if err != nil {
		return err
	}
	primaryPath, err := credentialPath(name)
	if err != nil {
		return err
	}
	primaryCredentials := storedCredentialProvider(verifier, primary, primaryPath, false)
	current, err := primaryCredentials(ctx)
	userID, user := strings.CutPrefix(current.SubjectID, "user:")
	if err != nil || !user || !ids.IsValid(userID, "usr") {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("project commands require the current Iori browser login")
	}
	actor := credentialActor(current)
	nativeCredentials, err := primary.registrationCredentialProvider(name, actor, verifier, native)
	if err != nil {
		return err
	}
	kaname, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: native.Audience, CAFile: native.CAFile, Credentials: nativeCredentials,
	})
	if err != nil {
		return err
	}
	defer kaname.CloseIdleConnections()
	projects, err := kaname.ListKanameProjects(ctx, actor.SubjectID)
	if err != nil {
		return err
	}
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
		reservationGrants, err := adminProjectReservationGrants(ctx, primary, actorProvider(primaryCredentials, actor),
			userID, project, options.reservation, options.application, controller)
		if err != nil {
			return err
		}
		grants = reservationGrants
	}
	state, err := ioriStateDir()
	if err != nil {
		return err
	}
	return applyAdminProjectGrants(ctx, kaname, native.Audience, state, actor.SubjectID, grants, stdout, stderr)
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
		return nil, errors.New("the Iori reservation is not for this user and selected Project")
	}
	env := &iamv1.ResourceRef{Type: "iori.environment", Id: address.GetEnvironmentId()}
	user := &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID}
	grants := []ioriclient.KanameProjectGrant{
		{ProjectID: project.ID, RoleID: adminProjectOperatorRole, Subject: user, Targets: []*iamv1.ResourceRef{env}},
		{ProjectID: project.ID, RoleID: adminProjectControllerRole, Subject: adminProjectServiceAccount(controller), Targets: []*iamv1.ResourceRef{env}},
	}
	if application == "" {
		app := &iamv1.ResourceRef{Type: "iori.application", Id: address.GetApplicationId()}
		grants[0].Targets = []*iamv1.ResourceRef{app, env}
		grants = append(grants,
			ioriclient.KanameProjectGrant{
				ProjectID: project.ID, RoleID: adminProjectImageUserRole, Subject: user, Targets: []*iamv1.ResourceRef{app},
			},
			ioriclient.KanameProjectGrant{
				ProjectID: project.ID, RoleID: adminProjectImagePublisherRole, Subject: user, Targets: []*iamv1.ResourceRef{app},
			},
		)
	}
	return grants, nil
}

func adminProjectServiceAccount(id string) *iamv1.Subject {
	return &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: id}
}
