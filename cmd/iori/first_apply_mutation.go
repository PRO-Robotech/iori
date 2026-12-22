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

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func executeFirstApply(ctx context.Context, session profileSession, catalog *projectCatalog, plan firstApplyPlan,
	cmd command, stdout, stderr io.Writer,
) int {
	ctx = withRevisionRecoveryProfile(ctx, cmd)
	action := "apply"
	if plan.source.Copy != nil {
		action = "copy"
	}
	repeat := "Repeat the confirmed " + action + " command in this session to recover the original request."
	state, err := ioriStateDir()
	if err != nil {
		return firstApplyError(ctx, stderr, "opening the protected journals", ioriclient.ResponseMeta{}, err, "")
	}
	prefix := filepath.Join(state, "apply-"+plan.journalKey)
	journal, result, err := reserveFirstApply(ctx, session, plan, prefix+"-environment.json", stderr)
	if err != nil {
		hint := repeat
		switch ioriclient.ExitCode(err) {
		case 4, 5:
			hint = "Check get apps and ask the application owner for reserveEnvironment access."
		case 6:
			hint = fmt.Sprintf("Check get envs --app app/%s for the name conflict.", plan.appID)
		}
		return firstApplyError(ctx, stderr, "reserving the environment", result.meta, err, hint)
	}
	defer journal.Close()
	reserved := journal.Record().Receipt
	target := reserved.ReservationTarget
	if err := grantFirstApply(ctx, catalog, target, state, plan, stderr); err != nil {
		hint := fmt.Sprintf("Check the exact grant package with project grant --project %s --plan --reservation %s --app %s. For denied access, ask the project owner for this environment grant.",
			target.ProjectID, reserved.OperationID, target.ApplicationID)
		return firstApplyError(ctx, stderr, "checking the environment grants", ioriclient.ResponseMeta{}, err, hint)
	}
	result, err = finishReservation(ctx, session, journal, result, nil)
	if err != nil {
		reportNativeRegistrationFailure(stderr, result.meta, err)
		return firstApplyError(ctx, stderr, "confirming the registration", result.meta, err,
			"Check both sessions with auth status. "+repeat)
	}

	job := isInitialOrdinaryJob(plan.manifest.spec)
	deploymentPath := prefix + "-" + plan.confirmation
	specPath := deploymentPath + "-revision.json"
	assignmentPath := prefix + "-assignment.json"
	assignmentHint := fmt.Sprintf("Inspect the assignment with get assignment --env env/%s.", target.EnvironmentID)
	revisionJournal, err := cliintent.Open(ctx, specPath)
	if err != nil && !errors.Is(err, cliintent.ErrNotFound) {
		return firstApplyError(ctx, stderr, "reading the revision intent", ioriclient.ResponseMeta{}, err, "")
	}
	if revisionJournal != nil {
		defer revisionJournal.Close()
		record := revisionJournal.Record()
		if err := checkFirstApplySpec(session, plan, record, target); err != nil {
			return firstApplyError(ctx, stderr, "verifying the saved revision intent", ioriclient.ResponseMeta{}, err, "")
		}
	}
	view, meta, err := session.client.GetEnvironment(ctx, target.EnvironmentID)
	if err == nil && !firstApplyEnvironmentMatches(view, target, plan.manifest.environment) {
		err = fmt.Errorf("%w. The confirmed environment no longer matches the reservation", errFirstApplyConflict)
	}
	if err == nil && revisionJournal == nil && view.GetSpecState() != "absent" {
		err = fmt.Errorf("%w. The environment already has a declaration", errFirstApplyConflict)
	}
	if err != nil {
		return firstApplyError(ctx, stderr, "checking the environment declaration", meta, err,
			fmt.Sprintf("Inspect the target with describe env/%s.", target.EnvironmentID))
	}
	if job && view.GetSpecState() == "absent" {
		// An older invocation could have requested workload placement while the environment was empty.
		if meta, err := checkFirstJobUnassigned(ctx, session.client, target); err != nil {
			return firstApplyError(ctx, stderr, "checking for an existing controller assignment before saving the Job", meta, err, assignmentHint)
		}
	}
	if revisionJournal == nil {
		validated, meta, err := session.client.ValidateSpec(ctx, target.EnvironmentID, plan.manifest.spec)
		if err == nil && plan.source.Copy != nil &&
			(validated.GetNormalizationVersion() != spec.WriteVersion(plan.manifest.spec) || !proto.Equal(validated.GetSpec(), plan.manifest.spec)) {
			err = fmt.Errorf("%w. Iori returned a different validated declaration for the copy", errCopyInput)
		}
		if err != nil {
			return firstApplyError(ctx, stderr, "validating the declaration in the new environment", meta, err,
				"Check the image and required references. Preview the deployment again after editing its inputs.")
		}
	}
	if !job {
		if _, meta, err := assignFirstApply(ctx, session, target, plan.controller, assignmentPath, 0, stderr); err != nil {
			return firstApplyError(ctx, stderr, "requesting the first controller assignment", meta, err, assignmentHint)
		}
	}
	if revisionJournal != nil {
		result, err = resumeSpecIntent(ctx, session, revisionJournal, revisionJournal.Record(), plan.manifest.spec, stderr)
	} else {
		input := &ioriv1.ReplaceSpecInput{WritePrecondition: view.GetWritePrecondition(), Spec: plan.manifest.spec}
		revisionJournal, err = createSpecIntent(ctx, session, specPath, cliintent.Deploy, target.Address(), input, plan.source)
		if err == nil {
			defer revisionJournal.Close()
			result, err = applyIntent(ctx, session, revisionJournal, input, stderr)
		} else {
			result = mutationResult{}
		}
	}
	if err == nil && (result.receipt.GetRevision() != 1 || result.operation.GetPrincipalType() != "user" ||
		result.operation.GetPrincipalId() != plan.operator || job && result.receipt.GetResult() != "saved") {
		err = fmt.Errorf("%w. The revision receipt did not confirm this user's first deployment", errFirstApplyConflict)
	}
	if err != nil {
		hint := repeat
		if job {
			var remote *ioriclient.APIError
			var attempt *cliintent.Attempt
			if revisionJournal != nil {
				attempt = revisionJournal.Record().Attempt
			}
			switch {
			case errors.As(err, &remote) && remote.Reason == "ASSIGNMENT_CONFLICT",
				attempt != nil && attempt.Conflict == "ASSIGNMENT_CONFLICT":
				hint = assignmentHint
			case errors.Is(err, errFirstApplyConflict):
				hint = fmt.Sprintf("Verify the first revision with status env/%s --revision 1.", target.EnvironmentID)
			}
		}
		return firstApplyError(ctx, stderr, "saving revision 1", result.meta, err, hint)
	}
	if job && !revisionRecoveryInteractive(ctx, stderr) {
		// The assignment is a second write. A non-interactive caller also needs
		// the verified revision receipt if it loses the subsequent reply.
		if !reportSavedRevision(stderr, result.operation.GetId(), target.EnvironmentID, 1) {
			return firstApplyError(ctx, stderr, "reporting the saved Job", result.meta, errors.New("cannot report the saved Job revision"), repeat)
		}
	} else {
		reportRevisionReceiptGuidance(ctx, stderr, result.operation.GetId(), target.EnvironmentID, 1)
	}
	if job {
		// The original assignment path may contain a request made before the Job was saved.
		meta, err := assignFirstApplyJob(ctx, session, target, plan, deploymentPath+"-assignment.json", stderr)
		if err != nil {
			hint := assignmentHint
			if !errors.Is(err, errFirstApplyConflict) && ioriclient.ExitCode(err) != 6 {
				hint += " " + repeat
			}
			return firstApplyError(ctx, stderr, "requesting the first controller assignment for the saved Job", meta, err, hint)
		}
	}
	_ = revisionJournal.Close()
	_ = journal.Close()
	return waitFirstApply(ctx, session.client, result, cmd, stdout, stderr)
}

func checkFirstJobUnassigned(ctx context.Context, client *ioriclient.Client, target cliintent.Target) (ioriclient.ResponseMeta, error) {
	assignment, meta, err := client.GetControllerAssignment(ctx, target.EnvironmentID)
	if err == nil && (cliintent.TargetFrom(assignment.GetAddress()) != target || assignment.GetState() != "not_requested") {
		err = fmt.Errorf("%w. The Job environment already has a controller assignment", errFirstApplyConflict)
	}
	return meta, err
}

func assignFirstApplyJob(ctx context.Context, session profileSession, target cliintent.Target, plan firstApplyPlan, path string,
	stderr io.Writer,
) (ioriclient.ResponseMeta, error) {
	journal, err := cliintent.Open(ctx, path)
	switch {
	case errors.Is(err, cliintent.ErrNotFound):
		if meta, err := checkFirstJobUnassigned(ctx, session.client, target); err != nil {
			return meta, err
		}
	case err != nil:
		return ioriclient.ResponseMeta{}, err
	default:
		// A lost reply may have committed before another writer advanced
		// the declaration. Recover only the original, revision-bound request.
		defer journal.Close()
		_, meta, err := resumeFirstAssignment(ctx, session, target, plan.controller, 1, journal, stderr)
		if err != nil {
			return meta, err
		}
	}

	version := spec.WriteVersion(plan.manifest.spec)
	expected, err := spec.NormalizeV1(plan.manifest.spec, version)
	if err != nil {
		return ioriclient.ResponseMeta{}, err
	}
	view, meta, err := session.client.GetEnvironment(ctx, target.EnvironmentID)
	if err != nil {
		return meta, err
	}
	current := view.GetCurrent()
	if !firstApplyEnvironmentMatches(view, target, plan.manifest.environment) ||
		current.GetRevision() != 1 || current.GetNormalizationVersion() != version ||
		current.GetSpecDigest() != expected.Digest || !proto.Equal(current.GetSpec(), expected.Spec) {
		return meta, fmt.Errorf("%w. The current declaration differs from the confirmed first Job revision", errFirstApplyConflict)
	}
	if journal == nil {
		_, meta, err = assignFirstApply(ctx, session, target, plan.controller, path, current.GetRevision(), stderr)
	}
	return meta, err
}

func reserveFirstApply(ctx context.Context, session profileSession, plan firstApplyPlan, path string, stderr io.Writer,
) (*cliintent.Journal, mutationResult, error) {
	input := ioriclient.ReservationInput{
		ApplicationID: plan.appID, Name: plan.manifest.environment, RecoveryProfile: session.nativeRegistration.recoveryDigest(false),
	}
	journal, result, err := openDeploymentReservation(ctx, session, input, path, stderr)
	if err != nil {
		return nil, result, err
	}
	address := journal.Record().Receipt.ReservationTarget
	if address.AccountID != plan.project.AccountID || address.ProjectID != plan.project.ID || address.ApplicationID != plan.appID {
		err = fmt.Errorf("%w. The reservation response differs from the selected project and application", errFirstApplyConflict)
	} else if plan.source.Copy != nil && address.EnvironmentID == plan.source.Copy.Address.EnvironmentID {
		err = fmt.Errorf("%w. The reservation response points to the source environment", errFirstApplyConflict)
	}
	if err != nil {
		_ = journal.Close()
		return nil, result, err
	}
	return journal, result, nil
}

func openDeploymentReservation(ctx context.Context, session profileSession, input ioriclient.ReservationInput, path string,
	stderr io.Writer,
) (*cliintent.Journal, mutationResult, error) {
	write, err := ioriclient.PrepareReservation(input)
	if err != nil {
		return nil, mutationResult{}, err
	}
	journal, err := cliintent.CreateReservation(ctx, path, session.client.Origin(), session.actor, write)
	if errors.Is(err, cliintent.ErrExists) {
		journal, err = cliintent.Open(ctx, path)
	}
	if err != nil {
		return nil, mutationResult{}, err
	}
	record := journal.Record()
	err = record.CheckIdentity(session.client.Origin(), session.actor)
	if err == nil && (record.Reservation == nil || *record.Reservation != input) {
		err = cliintent.ErrBodyMismatch
	}
	if err == nil {
		err = bindNativeRegistration(session.nativeRegistration, journal)
	}
	var result mutationResult
	if err == nil {
		result, err = recoverReservation(ctx, session, journal, record, stderr)
	}
	if err != nil {
		_ = journal.Close()
		return nil, result, err
	}
	return journal, result, nil
}

func grantFirstApply(ctx context.Context, catalog *projectCatalog, target cliintent.Target, state string,
	plan firstApplyPlan, stderr io.Writer,
) error {
	for _, grant := range adminProjectEnvironmentGrants(target.ProjectID, target.EnvironmentID, catalog.userID, plan.controller) {
		file, err := adminProjectGrantFile(state, catalog.registrationOrigin, catalog.actor.SubjectID, grant)
		if err != nil {
			return err
		}
		ticket, alreadyDone, err := completeAdminProjectGrant(ctx, catalog.kaname, catalog.actor.SubjectID, grant, file, stderr, nil, func(bindingID string) {
			if bindingID != "" {
				reportProjectGrantRecovery(ctx, stderr, grant, bindingID)
			}
		})
		if err == nil && alreadyDone {
			err = catalog.kaname.VerifyProjectGrant(ctx, catalog.actor.SubjectID, grant, ticket.BindingID)
		}
		if err == nil {
			continue
		}
		if code := ioriclient.ExitCode(err); ctx.Err() != nil || (code >= 2 && code <= 5) {
			return err
		}
		// A missing POST response may hide an accepted grant. Only a current
		// exact ACTIVE binding can resolve it without a saved operation ticket.
		visible, lookupErr := catalog.kaname.ListKanameProjectGrants(ctx, catalog.actor.SubjectID, target.ProjectID)
		if lookupErr != nil {
			return errors.Join(err, lookupErr)
		}
		status, bindingID, lookupErr := observeAdminProjectGrant(grant, visible, file)
		if lookupErr != nil {
			return errors.Join(err, lookupErr)
		}
		switch status {
		case "ACTIVE":
			if err := catalog.kaname.VerifyProjectGrant(ctx, catalog.actor.SubjectID, grant, bindingID); err != nil {
				return err
			}
		case projectGrantMultiple, "REVOKED":
			return fmt.Errorf("%w. The exact %s grant is %s", ioriclient.ErrProjectGrantConflict, grantRoleName(grant.RoleID), status)
		case "PENDING":
			return fmt.Errorf("%w. Check the pending grant with get grant/%s --project %s", err, bindingID, target.ProjectID)
		case projectGrantJournaled:
			return errors.Join(err, ioriclient.ErrAmbiguous)
		default:
			return err
		}
	}
	return nil
}

func firstApplyEnvironmentMatches(view *ioriv1.EnvironmentView, target cliintent.Target, name string) bool {
	env := view.GetEnvironment()
	return env.GetRegistration() == "confirmed" && env.GetName() == name && env.GetAccountId() == target.AccountID &&
		env.GetProjectId() == target.ProjectID && env.GetApplicationId() == target.ApplicationID && env.GetId() == target.EnvironmentID
}

func checkFirstApplySpec(session profileSession, plan firstApplyPlan, record cliintent.Record, target cliintent.Target) error {
	if err := record.CheckIdentity(session.client.Origin(), session.actor); err != nil {
		return err
	}
	if record.Kind != cliintent.Deploy || record.Target != target ||
		record.Source.EnvironmentDeployment != plan.source.EnvironmentDeployment {
		return cliintent.ErrBodyMismatch
	}
	saved, requested := record.Source.Copy, plan.source.Copy
	if (saved == nil) != (requested == nil) || requested != nil && *saved != *requested {
		return cliintent.ErrBodyMismatch
	}
	body, err := ioriclient.EncodeReplaceSpec(&ioriv1.ReplaceSpecInput{WritePrecondition: record.WritePrecondition, Spec: plan.manifest.spec})
	if err != nil {
		return err
	}
	return record.CheckBody(target, body)
}

func assignFirstApply(ctx context.Context, session profileSession, target cliintent.Target, controller, path string,
	expectedRevision int64, stderr io.Writer,
) (string, ioriclient.ResponseMeta, error) {
	write, err := ioriclient.PrepareAssignment(ioriclient.AssignmentInput{
		EnvironmentID: target.EnvironmentID, ControllerSubjectID: controller, ExpectedGeneration: 0, ExpectedSpecRevision: expectedRevision,
	})
	if err != nil {
		return "", ioriclient.ResponseMeta{}, err
	}
	journal, err := cliintent.CreateAssignment(ctx, path, session.client.Origin(), session.actor, write)
	if errors.Is(err, cliintent.ErrExists) {
		journal, err = cliintent.Open(ctx, path)
	}
	if err != nil {
		return "", ioriclient.ResponseMeta{}, err
	}
	defer journal.Close()
	return resumeFirstAssignment(ctx, session, target, controller, expectedRevision, journal, stderr)
}

func resumeFirstAssignment(ctx context.Context, session profileSession, target cliintent.Target, controller string,
	expectedRevision int64, journal *cliintent.Journal, stderr io.Writer,
) (string, ioriclient.ResponseMeta, error) {
	record := journal.Record()
	if err := record.CheckIdentity(session.client.Origin(), session.actor); err != nil {
		return "", ioriclient.ResponseMeta{}, err
	}
	saved, err := record.AssignmentRequest()
	expected := ioriclient.AssignmentInput{
		EnvironmentID: target.EnvironmentID, ControllerSubjectID: controller, ExpectedSpecRevision: expectedRevision,
	}
	if err != nil || saved.Input() != expected {
		return "", ioriclient.ResponseMeta{}, cliintent.ErrBodyMismatch
	}
	result, err := resumeAssignment(ctx, session, journal, record, stderr)
	if err != nil {
		return "", result.meta, err
	}
	assignment := journal.Record().Receipt.Assignment
	if assignment.Target != target || assignment.Generation != 1 {
		return "", result.meta, fmt.Errorf("%w. The assignment receipt differs from generation 1 at the reserved address", errFirstApplyConflict)
	}
	view, meta, err := session.client.GetControllerAssignment(ctx, target.EnvironmentID)
	if err != nil {
		return "", meta, err
	}
	entry := view.GetActive()
	if view.GetState() == "pending_barrier" {
		entry = view.GetPending()
	}
	if cliintent.TargetFrom(view.GetAddress()) != target || view.GetLastGeneration() != 1 || view.GetPlanState() != "usable" ||
		entry.GetGeneration() != 1 || entry.GetControllerSubjectId() != controller {
		return "", meta, fmt.Errorf("%w. The current assignment differs from the confirmed controller generation", errFirstApplyConflict)
	}
	return view.GetState(), meta, nil
}

func waitFirstApply(ctx context.Context, client *ioriclient.Client, result mutationResult, cmd command, stdout, stderr io.Writer) int {
	address := result.receipt.GetAddress()
	revision := result.receipt.GetRevision()
	previous := ""
	waited, err := cliwait.Wait(ctx, client, address.GetEnvironmentId(), &revision, cliwait.Options{
		ExpectedAddress: address, Timeout: cmd.timeout, Condition: cliwait.Ready,
		OnStatus: func(current cliwait.Result) {
			if state := current.Status.GetState(); state != previous {
				fmt.Fprintf(stderr, "Revision %d is %s.\n", revision, state)
				previous = state
			}
		},
	})
	if err == nil && waited.Status.GetCurrentAssignmentGeneration() != 1 {
		return firstApplyError(ctx, stderr, "checking the first revision status", waited.Meta, errFirstApplyConflict,
			fmt.Sprintf("Inspect the current assignment with get assignment --env env/%s.", address.GetEnvironmentId()))
	}
	var outputErr error
	switch {
	case cmd.output == "json":
		outputErr = json.NewEncoder(stdout).Encode(struct {
			Environment string `json:"environmentId"`
			Operation   string `json:"operationId"`
			Revision    int64  `json:"revision"`
			State       string `json:"state,omitempty"`
			Result      string `json:"result,omitempty"`
			Reason      string `json:"reason,omitempty"`
		}{address.GetEnvironmentId(), result.operation.GetId(), revision,
			waited.Status.GetState(), waited.Status.GetResult(), statusReason(waited.Status)})
	case waited.Status != nil:
		outputErr = writeStatus(stdout, "table", waited.Status)
	default:
		_, outputErr = fmt.Fprintf(stdout, "Revision %d saved for env/%s. Operation %s.\n",
			revision, address.GetEnvironmentId(), result.operation.GetId())
	}
	if outputErr != nil {
		fmt.Fprintln(stderr, "Cannot write the first deployment result.")
		return 1
	}
	if err != nil {
		return firstApplyError(ctx, stderr, "waiting for revision readiness", waited.Meta, err,
			fmt.Sprintf("Inspect the saved revision with status env/%s --revision %d.", address.GetEnvironmentId(), revision))
	}
	return 0
}
