// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type appOnboardingPlan struct {
	project      ioriclient.KanameProject
	accounts     ioriclient.ProjectGrantAccounts
	input        ioriclient.ReservationInput
	user         string
	confirmation string
}

func parseAppOnboarding(cmd command, flags *commandFlags, input ioriclient.ReservationInput, plan bool) (command, error) {
	if flagWasSet(flags, "project") || flagWasSet(flags, "reserve-only") || flagWasSet(flags, "intent-file") {
		return cmd, flags.argumentError("app create --plan or --confirm-grant uses the selected project and its own journals")
	}
	if !validContextName(input.Name) || !validContextName(input.InitialEnvironmentName) || cmd.timeout < 0 {
		return cmd, flags.argumentError("provide valid --name and --env-name labels and a nonnegative timeout")
	}
	if err := validateFirstDeploymentConfirmation(flags, plan, cmd.firstApplyConfirmation); err != nil {
		return cmd, err
	}
	cmd.name = "app onboarding"
	cmd.appOnboarding = input
	if !flagWasSet(flags, "o") && !flagWasSet(flags, "output") {
		cmd.output = "table"
	}
	return cmd, flags.validateOutput(cmd.output, "table", "json")
}

func runAppOnboarding(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	selected, err := readSelectedContext(cmd.profile)
	if err != nil || selected.Scope.ProjectID == "" {
		return reportContextNameError(stderr, ioriclient.ResponseMeta{}, errNamedProject)
	}
	if cmd.timeout == 0 {
		cmd.timeout = cliwait.DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, cmd.timeout)
	defer cancel()
	ctx = context.WithValue(ctx, registrationAccountKey{}, selected.Scope.AccountID)
	ctx, session, code, err := openSelectedResourceSession(ctx, selected, boundWithRegistration)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	catalog, err := readProjectCatalog(ctx, cmd.profile, selected.Scope.AccountID)
	if err != nil {
		return appOnboardingError(ctx, stderr, "reading the selected project", ioriclient.ResponseMeta{}, catalogLoginHint(cmd.profile, err),
			"Check both logins with auth status.")
	}
	defer catalog.kaname.CloseIdleConnections()
	project, accounts, err := deploymentProject(selected, session, catalog)
	if err != nil {
		return appOnboardingError(ctx, stderr, "checking the project and login", ioriclient.ResponseMeta{}, err, "")
	}
	driver := session.nativeRegistration
	if driver.workloadIdentityErr != nil || driver.workloadIdentity == nil {
		return appOnboardingError(ctx, stderr, "checking the installed workload federation", ioriclient.ResponseMeta{},
			errors.Join(errors.New("this application path requires an installed workload federation profile"), driver.workloadIdentityErr), "")
	}
	input := cmd.appOnboarding
	input.ProjectID = project.ID
	input.RecoveryProfile = driver.recoveryDigest(true)
	plan := appOnboardingPlan{project: project, accounts: accounts, input: input, user: catalog.userID}
	plan.confirmation = firstApplyDigest("iori-app-onboarding-v1", selected.Profile, session.client.Origin(), session.actor.SubjectID,
		session.actor.ClientID, project.AccountID, project.ID, input.Name, input.InitialEnvironmentName, input.RecoveryProfile,
		accounts.ReaderID, accounts.ControllerID)
	if cmd.firstApplyConfirmation == "" {
		if err := plan.write(ctx, stdout, cmd); err != nil {
			fmt.Fprintln(stderr, "Cannot write the application plan.")
			return 1
		}
		return 0
	}
	if cmd.firstApplyConfirmation != plan.confirmation {
		fmt.Fprintln(stderr, "The grant confirmation differs from the current names, project, login or registration profile. Run app create with --plan again.")
		return 6
	}
	return executeAppOnboarding(ctx, session, catalog, plan, cmd, stdout, stderr)
}

func executeAppOnboarding(ctx context.Context, session profileSession, catalog *projectCatalog, plan appOnboardingPlan,
	cmd command, stdout, stderr io.Writer,
) int {
	state, err := ioriStateDir()
	if err != nil {
		return appOnboardingError(ctx, stderr, "opening the protected journals", ioriclient.ResponseMeta{}, err, "")
	}
	prefix := filepath.Join(state, "app-onboarding-"+plan.confirmation)
	project := plan.project.ID
	repeat := "Repeat the confirmed app create command in this session to recover the original request."
	readerGrants := adminProjectReadGrants(project, plan.accounts.ReaderID, plan.accounts.ControllerID)
	if err := ensureOnboardingGrants(ctx, catalog, project, state, readerGrants, stderr); err != nil {
		return appOnboardingError(ctx, stderr, "checking the project reader grants", ioriclient.ResponseMeta{}, err,
			fmt.Sprintf("The project owner or administrator can inspect the exact grants with project grant --project %s --plan.", project))
	}
	journal, result, err := openDeploymentReservation(ctx, session, plan.input, prefix+"-reservation.json", stderr)
	if err != nil {
		hint := repeat
		switch ioriclient.ExitCode(err) {
		case 4, 5:
			hint = "Check get projects and ask the project owner for Iori application reservation access."
		case 6:
			hint = "Check get apps for an existing name. To continue a previous reservation, use its original operation from this console's output."
		}
		return appOnboardingError(ctx, stderr, "reserving the application", result.meta, err, hint)
	}
	defer journal.Close()
	reservation := journal.Record().Receipt
	target := reservation.ReservationTarget
	if target.AccountID != plan.project.AccountID || target.ProjectID != project {
		return appOnboardingError(ctx, stderr, "checking the reservation address", result.meta,
			fmt.Errorf("%w. The application reservation differs from the selected project", errFirstApplyConflict), "")
	}
	grants := adminProjectApplicationGrants(project, target.ApplicationID, target.EnvironmentID, plan.user, plan.accounts.ControllerID)
	if err := ensureOnboardingGrants(ctx, catalog, project, state, grants, stderr); err != nil {
		return appOnboardingError(ctx, stderr, "checking the application and environment grants", ioriclient.ResponseMeta{}, err,
			fmt.Sprintf("Check the exact grants with project grant --project %s --plan --reservation %s. %s", project, reservation.OperationID, repeat))
	}
	result, err = finishReservation(ctx, session, journal, result, nil)
	if err != nil {
		reportNativeRegistrationFailure(stderr, result.meta, err)
		return appOnboardingError(ctx, stderr, "confirming registration and workload federation", result.meta, err, repeat)
	}
	if err := verifyRecoveredWorkloadEnrollment(ctx, session, target.Address()); err != nil {
		return appOnboardingError(ctx, stderr, "checking the live workload federation", ioriclient.ResponseMeta{}, err,
			fmt.Sprintf("Save reservation operation %s for resume --operation after signing in again. %s", reservation.OperationID, repeat))
	}
	app, meta, err := session.client.GetApplication(ctx, target.ApplicationID)
	if err == nil && (app.GetId() != target.ApplicationID || app.GetRegistration() != "confirmed" ||
		app.GetAccountId() != target.AccountID || app.GetProjectId() != target.ProjectID || app.GetName() != plan.input.Name) {
		err = fmt.Errorf("%w. The confirmed application differs from the requested name or address", errFirstApplyConflict)
	}
	if err != nil {
		return appOnboardingError(ctx, stderr, "checking the registered application", meta, err, repeat)
	}
	env, meta, err := session.client.GetEnvironment(ctx, target.EnvironmentID)
	if err == nil && !firstApplyEnvironmentMatches(env, target, plan.input.InitialEnvironmentName) {
		err = fmt.Errorf("%w. The confirmed environment differs from the requested name or address", errFirstApplyConflict)
	}
	if err != nil {
		return appOnboardingError(ctx, stderr, "checking the registered environment", meta, err, repeat)
	}
	assignment, meta, err := assignFirstApply(ctx, session, target, plan.accounts.ControllerID, prefix+"-assignment.json", 0, stderr)
	if err != nil {
		return appOnboardingError(ctx, stderr, "requesting the first controller assignment", meta, err,
			fmt.Sprintf("Check get assignment --env env/%s. %s", target.EnvironmentID, repeat))
	}
	return writeAppOnboardingResult(ctx, cmd, target, reservation.OperationID, assignment, env.GetSpecState(), stdout, stderr)
}

// A live exact binding resolves a lost response. An indeterminate local marker
// or a visible pending binding with no matching operation must never start
// another grant. This is the same public grant and receipt path as project grant.
func ensureOnboardingGrants(ctx context.Context, catalog *projectCatalog, project, state string,
	grants []ioriclient.KanameProjectGrant, stderr io.Writer,
) error {
	subject := catalog.actor.SubjectID
	visible, err := catalog.kaname.ListKanameProjectGrants(ctx, subject, project)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		file, err := adminProjectGrantFile(state, catalog.registrationOrigin, subject, grant)
		if err != nil {
			return err
		}
		status, bindingID, err := observeAdminProjectGrant(grant, visible, file)
		if err != nil {
			return err
		}
		switch status {
		case "ACTIVE":
			// Recheck the exact active binding below.
		case "PENDING":
			current, err := readAdminProjectGrant(file)
			if err != nil || current.Ticket.BindingID != bindingID || !ids.IsValid(current.Ticket.OperationID, "iop") {
				return fmt.Errorf("%w. Check the pending %s grant with get grant/%s --project %s",
					ioriclient.ErrProjectGrantConflict, grantRoleName(grant.RoleID), bindingID, project)
			}
			// Poll the operation from this session's protected record.
			fallthrough
		case projectGrantNotVisible, projectGrantJournaled:
			ticket, _, err := completeAdminProjectGrant(ctx, catalog.kaname, subject, grant, file, stderr, nil, nil)
			if err != nil {
				return err
			}
			bindingID = ticket.BindingID
		default:
			return fmt.Errorf("%w. The exact %s grant is %s", ioriclient.ErrProjectGrantConflict, grantRoleName(grant.RoleID), status)
		}
		if err := catalog.kaname.VerifyProjectGrant(ctx, subject, grant, bindingID); err != nil {
			return err
		}
	}
	return nil
}

func (p appOnboardingPlan) write(ctx context.Context, out io.Writer, cmd command) error {
	type grantRow struct {
		Role    string   `json:"role"`
		Subject string   `json:"subject"`
		Targets []string `json:"targets"`
	}
	grants := adminProjectReadGrants(p.project.ID, p.accounts.ReaderID, p.accounts.ControllerID)
	grants = append(grants, adminProjectApplicationGrants(p.project.ID, "NEW_APP_ID", "NEW_ENV_ID", p.user, p.accounts.ControllerID)...)
	rows := make([]grantRow, 0, len(grants))
	for _, grant := range grants {
		var targets []string
		for _, target := range grant.Targets {
			targets = append(targets, target.GetType()+"/"+target.GetId())
		}
		rows = append(rows, grantRow{grantRoleName(grant.RoleID), adminProjectGrantSubjectType(grant) + "/" + grant.Subject.GetId(), targets})
	}
	confirm := fmt.Sprintf("app create --name %s --env-name %s --confirm-grant %s", p.input.Name, p.input.InitialEnvironmentName, p.confirmation)
	if adminTunnelWorkspace(ctx) == "" {
		confirm = "iori " + confirm
	}
	if cmd.profile != "default" {
		confirm += " --profile " + cmd.profile
	}
	if cmd.output == "json" {
		return json.NewEncoder(out).Encode(struct {
			Account      string     `json:"accountId"`
			Project      string     `json:"projectId"`
			Application  string     `json:"applicationName"`
			Environment  string     `json:"environmentName"`
			Actions      []string   `json:"actions"`
			Grants       []grantRow `json:"grants"`
			Confirmation string     `json:"confirmation"`
			Confirm      string     `json:"confirmCommand"`
		}{p.project.AccountID, p.project.ID, p.input.Name, p.input.InitialEnvironmentName,
			[]string{"register application and environment", "enroll workload federation", "request controller generation 1"},
			rows, p.confirmation, confirm})
	}
	if _, err := fmt.Fprintf(out, "New application %s with environment %s in account/%s project/%s\n",
		p.input.Name, p.input.InitialEnvironmentName, p.project.AccountID, p.project.ID); err != nil {
		return err
	}
	table := resourceTable{header: []string{"ROLE", "SUBJECT", "TARGETS"}}
	for _, row := range rows {
		table.add(row.Role, row.Subject, strings.Join(row.Targets, ", "))
	}
	if err := table.write(out, "table"); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Confirmation registers both resources, enrolls their workload federation and requests controller generation 1.\n  %s\n", confirm)
	return err
}

func writeAppOnboardingResult(ctx context.Context, cmd command, target cliintent.Target, operation, assignment, specState string,
	stdout, stderr io.Writer,
) int {
	prefix := ""
	if adminTunnelWorkspace(ctx) == "" {
		prefix = "iori "
	}
	profileFlag := ""
	if cmd.profile != "default" {
		profileFlag = " --profile " + cmd.profile
	}
	selectApp := fmt.Sprintf("%scontext use --app app/%s%s", prefix, target.ApplicationID, profileFlag)
	importImage := prefix + "image import --source SOURCE_IMAGE" + profileFlag
	apply := fmt.Sprintf("%sapply env/%s -f FILE --if-empty --wait%s", prefix, target.EnvironmentID, profileFlag)
	next := []string{selectApp, importImage, apply}
	if specState != "absent" {
		next = []string{selectApp, fmt.Sprintf("%sdescribe env/%s%s", prefix, target.EnvironmentID, profileFlag)}
	}
	var err error
	if cmd.output == "json" {
		err = json.NewEncoder(stdout).Encode(struct {
			Application          string   `json:"applicationId"`
			Environment          string   `json:"environmentId"`
			ReservationOperation string   `json:"reservationOperationId"`
			Federation           string   `json:"workloadFederation"`
			AssignmentGeneration int      `json:"assignmentGeneration"`
			AssignmentState      string   `json:"assignmentState"`
			Next                 []string `json:"nextCommands"`
		}{target.ApplicationID, target.EnvironmentID, operation, "enrolled", 1, assignment, next})
	} else {
		_, err = fmt.Fprintf(stdout, "app/%s and env/%s registered. Workload federation enrolled. Controller assignment generation 1 is %s.\n",
			target.ApplicationID, target.EnvironmentID, assignment)
		if err == nil {
			_, err = fmt.Fprintf(stdout, "Save reservation operation %s to resume after reconnecting.\n  %s\n", operation, selectApp)
		}
		if err == nil && specState == "absent" {
			_, err = fmt.Fprintf(stdout, "Import a digest-pinned image from the approved iori/imports repository.\n  %s\nUse the returned image in FILE, then run this command.\n  %s\n",
				importImage, apply)
		} else if err == nil {
			_, err = fmt.Fprintln(stdout, "  "+next[1])
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "Cannot write the registered application and environment.")
		return 1
	}
	return 0
}

func appOnboardingError(ctx context.Context, stderr io.Writer, stage string, meta ioriclient.ResponseMeta, err error, hint string) int {
	return deploymentFlowError(ctx, stderr, "Application setup", stage, meta, err, hint)
}
