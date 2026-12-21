// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func runNotesMigrationRender(ctx context.Context, cmd command, selected selectedContext, session profileSession,
	job cliintent.Target, jobView *ioriv1.EnvironmentView, image string, stdout, stderr io.Writer,
) int {
	if !notesMigrationEnvironmentEmpty(jobView) {
		return notesRenderError(ctx, stderr, "checking that the Job environment is empty", ioriclient.ResponseMeta{}, errFirstApplyConflict,
			"Choose a new confirmed environment for the Notes migration Job.")
	}
	if meta, err := checkNotesMigrationAssignment(ctx, session.client, job); err != nil {
		return notesRenderError(ctx, stderr, "checking that the Job environment is unassigned", meta, err,
			"Choose a new confirmed environment and save its first Job before requesting the first assignment.")
	}
	app, meta, err := session.client.GetApplication(ctx, job.ApplicationID)
	if err != nil {
		return notesRenderError(ctx, stderr, "reading the selected application", meta, err, "")
	}
	if app.GetId() != job.ApplicationID || app.GetProjectId() != job.ProjectID || app.GetAccountId() != job.AccountID ||
		app.GetRegistration() != "confirmed" {
		return reportContextNameError(stderr, meta, errNamedScope)
	}

	selector := cmd.notesSpec.databaseEnv
	id, meta, err := resolveContextEnvironment(ctx, session.client, selected.Scope, selector)
	if err != nil {
		return reportContextNameError(stderr, meta, err)
	}
	if id == job.EnvironmentID {
		return notesRenderError(ctx, stderr, "checking the two environment selections", meta, errFirstApplyConflict,
			"Choose different environments for the Job and PostgreSQL order.")
	}
	order := job
	order.EnvironmentID = id
	orderView, meta, err := readNotesMigrationEnvironment(ctx, session.client, order, selector)
	if err != nil {
		return notesRenderError(ctx, stderr, "reading the PostgreSQL order environment", meta, err, "")
	}
	source, err := notesOrderSource(orderView, image)
	revision := orderView.GetCurrent().GetRevision()
	if err == nil && (orderView.GetSpecState() != "present" || revision < 1) {
		err = errFirstApplyConflict
	}
	if err != nil {
		hint := "Keep the suspended Notes order with the installed Notes image until the migration has completed."
		if cmd.notesSpec.image.Digest != "" {
			hint = "Keep the suspended Notes order until the migration has completed. Use the same --image as the saved order."
		}
		return notesRenderError(ctx, stderr, "checking the saved Notes order", meta, err, hint)
	}
	if err := checkNotesDatabaseReady(ctx, session.client, order, source, revision); err != nil {
		return notesRenderError(ctx, stderr, "checking PostgreSQL readiness", ioriclient.ResponseMeta{}, err,
			fmt.Sprintf("Run wait --for=condition=Ready database/%s --env env/%s", source, id))
	}

	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return notesRenderError(ctx, stderr, "checking the registration login", ioriclient.ResponseMeta{}, catalogLoginHint(cmd.profile, err),
			"Run auth login --acr 2 and auth login --registration --acr 2 with the original user.")
	}
	defer catalog.kaname.CloseIdleConnections()
	if catalog.actor != session.actor || !selected.matchesProfile(cmd.profile, catalog.primary) {
		return notesRenderError(ctx, stderr, "checking the registration login", ioriclient.ResponseMeta{}, cliintent.ErrIdentityMismatch, "")
	}
	enrollment, err := readVerifiedWorkloadEnrollment(ctx, session, order.Address())
	if err != nil {
		return notesRenderError(ctx, stderr, "checking the application workload enrollment", ioriclient.ResponseMeta{}, err, "")
	}
	ctx, cancel := context.WithDeadline(ctx, enrollment.GetExpiresAt().AsTime())
	defer cancel()
	grant, err := readNotesSpecGrant(ctx, catalog, order, enrollment.GetServiceAccountId(), "database", source, notesDatabaseRequest)
	if err != nil {
		return notesRenderError(ctx, stderr, "checking the exact PostgreSQL workload grant", ioriclient.ResponseMeta{}, err, "")
	}
	registration := ioriclient.DatabaseRegistrationScope{
		Address: order.Address(), SourceID: source, ServiceAccountID: enrollment.GetServiceAccountId(), BindingID: grant.bindingID,
	}
	version, err := catalog.kaname.ReadDatabaseRegistration(ctx, registration, catalog.actor.SubjectID)
	if err == nil {
		if stamp, valid := databaseidentity.RegistrationTime(version); !valid || stamp.After(time.Now()) {
			err = errors.New("the exact PostgreSQL registration version is unavailable")
		}
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "reading the exact PostgreSQL registration version", ioriclient.ResponseMeta{}, grant.diagnostic(order, err), "")
	}

	validated, meta, err := validateNotesDeclaration(ctx, session.client, job.EnvironmentID, notesMigrationSpec(image, id, version))
	if err != nil {
		return notesRenderError(ctx, stderr, "validating the Job declaration and its image", meta, err,
			"Check "+cmd.notesSpec.imageImportCommand(job.ApplicationID))
	}
	appAddress := &ioriv1.ApplicationAddress{AccountId: job.AccountID, ProjectId: job.ProjectID, ApplicationId: job.ApplicationID}
	currentEnrollment, err := session.client.ReadCurrentWorkloadEnrollment(ctx, appAddress, catalog.actor.SubjectID)
	if err == nil && !proto.Equal(currentEnrollment, enrollment) {
		err = fmt.Errorf("%w. The Iori workload enrollment changed during Notes rendering", errFirstApplyConflict)
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "rechecking the application workload enrollment", ioriclient.ResponseMeta{}, err, "")
	}
	if err := grant.confirm(ctx, catalog, order); err != nil {
		return notesRenderError(ctx, stderr, "rechecking the exact PostgreSQL workload grant", ioriclient.ResponseMeta{}, err, "")
	}
	confirmedVersion, err := catalog.kaname.ReadDatabaseRegistration(ctx, registration, catalog.actor.SubjectID)
	if err == nil && confirmedVersion != version {
		err = fmt.Errorf("%w. The PostgreSQL registration version changed during rendering", errFirstApplyConflict)
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "rechecking the exact PostgreSQL registration version", ioriclient.ResponseMeta{}, grant.diagnostic(order, err), "")
	}

	currentOrder, meta, err := readNotesMigrationEnvironment(ctx, session.client, order, selector)
	if err == nil && (currentOrder.GetSpecState() != orderView.GetSpecState() ||
		!proto.Equal(currentOrder.GetCurrent(), orderView.GetCurrent()) || !notesOrderMatches(currentOrder, source)) {
		err = fmt.Errorf("%w. The PostgreSQL order changed during rendering", errFirstApplyConflict)
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "rechecking the PostgreSQL order environment", meta, err, "")
	}
	currentJob, meta, err := readNotesMigrationEnvironment(ctx, session.client, job, cmd.envID)
	if err == nil && !notesMigrationEnvironmentEmpty(currentJob) {
		err = fmt.Errorf("%w. The migration Job environment changed during rendering", errFirstApplyConflict)
	}
	if err != nil {
		return notesRenderError(ctx, stderr, "rechecking the migration Job environment", meta, err, "")
	}
	if meta, err := checkNotesMigrationAssignment(ctx, session.client, job); err != nil {
		return notesRenderError(ctx, stderr, "rechecking that the Job environment is unassigned", meta, err, "")
	}
	if err := checkNotesDatabaseReady(ctx, session.client, order, source, revision); err != nil {
		return notesRenderError(ctx, stderr, "rechecking PostgreSQL readiness", ioriclient.ResponseMeta{}, err, "")
	}
	if err := ctx.Err(); err != nil {
		return notesRenderError(ctx, stderr, "writing the declaration", ioriclient.ResponseMeta{}, err, "")
	}
	file, code := writeNotesDeclaration(cmd, validated, stdout, stderr)
	if code != 0 {
		return code
	}
	controller := "CONTROLLER_SUBJECT_ID"
	if registration := catalog.primary.Registration; registration != nil && ids.IsValid(registration.GrantAccounts.ControllerID, "sva") {
		controller = registration.GrantAccounts.ControllerID
	}
	env := job.EnvironmentID
	fmt.Fprintf(stderr, "Apply the migration Job.\napply env/%s -f %s --if-empty\n", env, file)
	fmt.Fprintf(stderr, "Request the first assignment after saving the Job.\nenv assign --env env/%s --controller %s --expected-generation 0 --expected-spec-revision 1\n", env, controller)
	fmt.Fprintf(stderr, "Check that the assignment is active.\nget assignment --env env/%s\n", env)
	fmt.Fprintf(stderr, "Inspect the saved Job once assigned. Check that it targets database/%s in env/%s.\n", source, id)
	fmt.Fprintf(stderr, "database migration preview --env env/%s\n", env)
	fmt.Fprintf(stderr, "Use the full TARGET DIGEST from preview to approve the Job.\ndatabase migration approve --env env/%s --target-digest sha256:DIGEST\n", env)
	return 0
}

func checkNotesMigrationAssignment(ctx context.Context, client *ioriclient.Client, job cliintent.Target) (ioriclient.ResponseMeta, error) {
	assignment, meta, err := client.GetControllerAssignment(ctx, job.EnvironmentID)
	if err == nil && (!proto.Equal(assignment.GetAddress(), job.Address()) || assignment.GetState() != "not_requested") {
		err = fmt.Errorf("%w. The migration requires the first controller assignment after the Job is saved", errFirstApplyConflict)
	}
	return meta, err
}

func notesMigrationEnvironmentEmpty(view *ioriv1.EnvironmentView) bool {
	return view.GetSpecState() == "absent" && view.GetCurrent() == nil && len(view.GetDatabaseOrderTargets()) == 0
}

func readNotesMigrationEnvironment(ctx context.Context, client *ioriclient.Client, target cliintent.Target, selector string,
) (*ioriv1.EnvironmentView, ioriclient.ResponseMeta, error) {
	view, meta, err := client.GetEnvironment(ctx, target.EnvironmentID)
	if err == nil && (!notesEnvironmentMatches(view, target) ||
		(!jwsv1.ValidEnvironmentID(selector) && view.GetEnvironment().GetName() != selector)) {
		err = errNamedScope
	}
	return view, meta, err
}

func notesMigrationSpec(image, databaseEnv, version string) *ioriv1.ApplicationSpec {
	return &ioriv1.ApplicationSpec{
		SchemaVersion: "1",
		Components: []*ioriv1.ComponentSpec{{
			ComponentId: "migrate", Kind: "job", Image: image, RunKey: proto.String("notes-schema-001"),
			Args: &ioriv1.StringValues{Values: []string{"migrate"}},
			DatabaseMigration: &ioriv1.JobDatabaseMigration{
				EnvironmentId: databaseEnv, RequestId: notesDatabaseRequest, RegisteredVersion: version,
			},
		}},
	}
}
