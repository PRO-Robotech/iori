// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/replaceoperation"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errPrecondition       = errors.New("invalid Iori write precondition file or target")
	errResumeSource       = errors.New("cannot reconstruct the original Iori declaration")
	errUnsupportedKind    = errors.New("this Iori intent kind is unsupported by resume")
	errSavedConflict      = errors.New("Iori intent has a recorded terminal conflict")
	errDeployIntentExists = errors.New("Iori intent file already exists")
	errDeployBaseChanged  = errors.New("the environment no longer has the revision required by --if-revision")
)

type mutationResult struct {
	operation           *operation.Operation
	receipt             *ioriv1.ReplaceSpecReceipt
	vaultReceipt        *ioriv1.VaultItemMutationReceipt
	reservation         *cliintent.Receipt
	meta                ioriclient.ResponseMeta
	waitCondition       cliwait.Condition
	conflictEnvironment string
	conflictReason      string
}

func runMutation(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	var spec *ioriv1.ApplicationSpec
	if cmd.name == "deploy" || cmd.name == "promote" {
		var err error
		spec, err = readSpec(cmd.specFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	session, code, err := profileClient(ctx, cmd.profile, boundWithRegistration)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	ctx = withRevisionRecoveryProfile(ctx, cmd)

	var result mutationResult
	switch cmd.name {
	case "app create", "env create":
		result, err = reserve(ctx, session, cmd, stderr)
	case "env assign":
		result, err = assign(ctx, session, cmd, stderr)
	case "deploy":
		result, err = deploy(ctx, session, cmd, spec, stderr)
	case "rollback":
		result, err = rollback(ctx, session, cmd, stderr)
	case "promote":
		result, err = promote(ctx, session, cmd, spec, stderr)
	case "stop", "start":
		result, err = changeWorkloadState(ctx, session, cmd, stderr)
	case "resume":
		if cmd.operationID != "" {
			result, err = resumeRegistrationOperation(ctx, session, cmd.operationID, stderr)
		} else {
			result, err = resume(ctx, session, cmd.intentFile, cmd.wait, stderr)
		}
	}
	code = mutationExitCode(err)
	if err != nil {
		writeRequestError(stderr, result.meta, err)
	}
	if result.conflictEnvironment != "" && (cmd.name == "resume" || cmd.name == "deploy" && cmd.baseRevision > 0) {
		reportDeployConflict(ctx, stderr, result.conflictEnvironment, result.conflictReason)
	}
	if result.vaultReceipt != nil {
		return writeVaultResult(stdout, stderr, result, code)
	}
	if result.receipt == nil {
		if result.operation != nil {
			if err := writeResult(stdout, "operation get", result.operation); err != nil {
				fmt.Fprintln(stderr, "cannot write the Iori response")
				return 1
			}
		}
		return code
	}

	// A validated server receipt remains usable even if local journal saving fails.
	reportRevisionReceiptGuidance(ctx, stderr, result.operation.GetId(), result.receipt.GetAddress().GetEnvironmentId(), result.receipt.GetRevision())
	var status *ioriv1.RevisionStatus
	if err == nil && cmd.wait {
		address := result.receipt.GetAddress()
		revision := result.receipt.GetRevision()
		var previous string
		waited, waitErr := cliwait.Wait(ctx, session.client, address.GetEnvironmentId(), &revision, cliwait.Options{
			Timeout: cmd.timeout, ExpectedAddress: address, Condition: result.waitCondition,
			OnStatus: func(current cliwait.Result) {
				state := current.Status.GetState()
				if state != previous {
					fmt.Fprintf(stderr, "Revision %d is %s\n", current.Revision, state)
					previous = state
				}
			},
		})
		status, code = waited.Status, cliwait.ExitCode(waitErr)
		if waitErr != nil {
			writeRequestError(stderr, waited.Meta, waitErr)
		} else if status.GetResult() == "suspended" && status.GetLastObservation().GetComponents()[0].GetKind() == "web" {
			fmt.Fprintln(stderr, "The HTTPS address and certificate are retained. Its backend will be unavailable until the workload starts.")
		}
	}
	if err := writeMutationResult(stdout, result, status); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return code
}

func deploy(ctx context.Context, session profileSession, cmd command, spec *ioriv1.ApplicationSpec, stderr io.Writer) (mutationResult, error) {
	var result mutationResult
	source := cliintent.Source{SpecPath: cmd.specFile, PreconditionOnly: cmd.preconditionFile != ""}
	var address *ioriv1.EnvironmentAddress
	var precondition string
	if source.PreconditionOnly {
		var account string
		var err error
		precondition, account, err = loadWritePrecondition(cmd.preconditionFile, session.client.Origin(), cmd.envID)
		if err != nil {
			return result, err
		}
		address = &ioriv1.EnvironmentAddress{EnvironmentId: cmd.envID, AccountId: account}
	} else {
		view, meta, err := session.client.GetEnvironment(ctx, cmd.envID)
		result.meta = meta
		if err != nil {
			return result, err
		}
		environment := view.GetEnvironment()
		if environment.GetRegistration() != "confirmed" {
			return result, errors.New("Iori deploy requires a confirmed environment")
		}
		if cmd.ifEmpty && view.GetSpecState() != "absent" {
			return result, errCopyConflict
		}
		address = &ioriv1.EnvironmentAddress{
			AccountId: environment.GetAccountId(), ProjectId: environment.GetProjectId(),
			ApplicationId: environment.GetApplicationId(), EnvironmentId: environment.GetId(),
		}
		if cmd.baseRevision > 0 && view.GetCurrent().GetRevision() != cmd.baseRevision {
			if !reportSavedDeployRecovery(ctx, session, cmd, address, spec, stderr) {
				reportDeployConflict(ctx, stderr, address.GetEnvironmentId(), "SPEC_CONFLICT")
			}
			return result, errDeployBaseChanged
		}
		precondition = view.GetWritePrecondition()
	}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: precondition, Spec: spec}
	journal, err := createSpecIntent(ctx, session, cmd.intentFile, cliintent.Deploy, address, input, source)
	if err != nil {
		if cmd.baseRevision > 0 && errors.Is(err, cliintent.ErrExists) {
			reportSavedDeployRecovery(ctx, session, cmd, address, spec, stderr)
			return result, errDeployIntentExists
		}
		return result, err
	}
	defer journal.Close()
	if cmd.baseRevision > 0 && revisionRecoveryInteractive(ctx, stderr) {
		reportDeployResume(ctx, journal.Path(), stderr)
	}
	return applyIntent(ctx, session, journal, input, stderr)
}

func createSpecIntent(ctx context.Context, session profileSession, path string, kind cliintent.Kind,
	address *ioriv1.EnvironmentAddress, input *ioriv1.ReplaceSpecInput, source cliintent.Source,
) (*cliintent.Journal, error) {
	body, err := ioriclient.EncodeReplaceSpec(input)
	if err != nil {
		return nil, err
	}
	intent, err := cliintent.New(kind, session.client.Origin(), session.actor, address, input.GetWritePrecondition(), body, source)
	if err != nil {
		return nil, err
	}
	return cliintent.Create(ctx, path, intent)
}

func resume(ctx context.Context, session profileSession, path string, wait bool, stderr io.Writer) (mutationResult, error) {
	var result mutationResult
	journal, err := cliintent.Open(ctx, path)
	if err != nil {
		return result, err
	}
	defer journal.Close()
	record := journal.Record()
	if root := adminTunnelWorkspace(ctx); root != "" &&
		(!validAdminTunnelFile(root, record.Source.SpecPath) ||
			(record.Vault != nil && !validAdminTunnelFile(root, record.Vault.ValuesPath))) {
		return result, errors.New("attached console intent refers outside the current session")
	}
	if err := record.CheckIdentity(session.client.Origin(), session.actor); err != nil {
		return result, err
	}
	if record.Vault != nil {
		if wait {
			return result, errVaultWait
		}
		return resumeVault(ctx, session, journal, record, stderr)
	}
	if record.Reservation != nil {
		if wait {
			return result, errReservationWait
		}
		return resumeReservation(ctx, session, journal, record, stderr)
	}
	if record.Kind == cliintent.AssignController {
		if wait {
			return result, errAssignmentWait
		}
		return resumeAssignment(ctx, session, journal, record, stderr)
	}
	switch record.Kind {
	case cliintent.Deploy, cliintent.Rollback, cliintent.Promote, cliintent.Stop, cliintent.Start:
	default:
		return result, errUnsupportedKind
	}
	return resumeSpecIntent(ctx, session, journal, record, nil, stderr)
}

func resumeSpecIntent(ctx context.Context, session profileSession, journal *cliintent.Journal, record cliintent.Record,
	spec *ioriv1.ApplicationSpec, stderr io.Writer,
) (mutationResult, error) {
	var result mutationResult
	if record.Receipt != nil {
		op, meta, err := session.client.GetOperation(ctx, record.Receipt.OperationID)
		result.meta = meta
		if err != nil {
			return result, err
		}
		receipt, err := ioriclient.DecodeReplaceSpecReceipt(op, record.Target.Address())
		if err != nil {
			return result, err
		}
		if receipt.GetRevision() != record.Receipt.Revision {
			return result, errors.New("Iori operation revision differs from the saved receipt")
		}
		return mutationResult{operation: op, receipt: receipt, meta: meta, waitCondition: revisionCondition(record.Kind)}, nil
	}
	if record.Attempt != nil && record.Attempt.Conflict != "" {
		result.meta.RequestID = record.Attempt.RequestID
		if record.Kind == cliintent.Deploy {
			result.conflictEnvironment = record.Target.EnvironmentID
			result.conflictReason = record.Attempt.Conflict
		}
		return result, fmt.Errorf("%w (%s)", errSavedConflict, record.Attempt.Conflict)
	}
	var err error
	if spec == nil && record.Source.Copy != nil {
		spec, result.meta, err = resumeFirstCopy(ctx, session.client, record)
	} else if spec == nil {
		switch record.Kind {
		case cliintent.Deploy, cliintent.Promote:
			if record.Source.EnvironmentDeployment {
				var manifest environmentDeployment
				manifest, err = readEnvironmentDeployment(record.Source.SpecPath)
				spec = manifest.spec
			} else {
				spec, err = readSpec(record.Source.SpecPath)
			}
			if err != nil {
				return result, errResumeSource
			}
		case cliintent.Rollback:
			spec, result.meta, err = resumeRollback(ctx, session.client, record)
		case cliintent.Stop, cliintent.Start:
			spec, result.meta, err = resumeWorkloadState(ctx, session.client, record)
		}
	}
	if err != nil {
		return result, err
	}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: record.WritePrecondition, Spec: spec}
	body, err := ioriclient.EncodeReplaceSpec(input)
	if err != nil {
		return result, errResumeSource
	}
	if err := record.CheckBody(record.Target, body); err != nil {
		return result, err
	}
	return applyIntent(ctx, session, journal, input, stderr)
}

func applyIntent(ctx context.Context, session profileSession, journal *cliintent.Journal,
	input *ioriv1.ReplaceSpecInput, stderr io.Writer,
) (mutationResult, error) {
	if _, err := fmt.Fprintln(stderr, "Iori intent file", journal.Path()); err != nil {
		return mutationResult{}, errors.New("cannot report the Iori intent path")
	}
	intent := journal.Record().Intent
	address := intent.Target.Address()
	ownerAccount := session.activeAccount
	if ownerAccount == "" {
		ownerAccount = address.GetAccountId()
	}
	candidate := replaceoperation.ID(address.GetEnvironmentId(), intent.Actor.SubjectID, ownerAccount, intent.IdempotencyKey)
	if err := reportRevisionCandidateGuidance(ctx, stderr, candidate); err != nil {
		return mutationResult{}, err
	}
	ctx = context.WithValue(ctx, specMutationAccountKey{}, session.activeAccount)
	op, meta, err := session.client.ReplaceSpec(ctx, address, input, intent.IdempotencyKey)
	if err != nil {
		observeFailedAttempt(journal, meta, err, stderr)
		result := mutationResult{meta: meta}
		var remote *ioriclient.APIError
		if intent.Kind == cliintent.Deploy && errors.As(err, &remote) && intent.AllowsConflict(remote.Reason) {
			result.conflictEnvironment = address.GetEnvironmentId()
			result.conflictReason = remote.Reason
		}
		return result, err
	}
	receipt, err := ioriclient.DecodeReplaceSpecReceipt(op, address)
	if err != nil {
		return mutationResult{meta: meta}, ioriclient.ErrAmbiguous
	}
	result := mutationResult{operation: op, receipt: receipt, meta: meta, waitCondition: revisionCondition(intent.Kind)}
	err = journal.SaveReceipt(cliintent.Receipt{OperationID: op.GetId(), Revision: receipt.GetRevision(), RequestID: meta.RequestID})
	return result, err
}

func revisionCondition(kind cliintent.Kind) cliwait.Condition {
	switch kind {
	case cliintent.Stop:
		return cliwait.Suspended
	case cliintent.Start:
		return cliwait.Ready
	default:
		return cliwait.Converged
	}
}

func observeFailedAttempt(journal *cliintent.Journal, meta ioriclient.ResponseMeta, requestErr error, stderr io.Writer) {
	if err := saveFailedAttempt(journal, meta, requestErr); err != nil {
		fmt.Fprintln(stderr, err)
	}
}

func saveFailedAttempt(journal *cliintent.Journal, meta ioriclient.ResponseMeta, requestErr error) error {
	var remote *ioriclient.APIError
	attempt := cliintent.Attempt{RequestID: meta.RequestID}
	if errors.As(requestErr, &remote) && journal.Record().AllowsConflict(remote.Reason) {
		attempt.Conflict = remote.Reason
	}
	if attempt.Conflict != "" || (attempt.RequestID != "" && errors.Is(requestErr, ioriclient.ErrAmbiguous)) {
		return journal.SaveAttempt(attempt)
	}
	return nil
}

func loadWritePrecondition(path, origin, environment string) (string, string, error) {
	raw, err := trustedfile.Read(path, 8<<10, false)
	if err != nil {
		return "", "", errPrecondition
	}
	data, err := jcs.Transform(raw)
	if err != nil {
		return "", "", errPrecondition
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || (len(fields) != 3 && len(fields) != 4) {
		return "", "", errPrecondition
	}
	var fileOrigin, envID, precondition, account string
	if json.Unmarshal(fields["apiOrigin"], &fileOrigin) != nil || json.Unmarshal(fields["environmentId"], &envID) != nil ||
		json.Unmarshal(fields["writePrecondition"], &precondition) != nil || envID != environment || precondition == "" {
		return "", "", errPrecondition
	}
	if len(fields) == 4 && (json.Unmarshal(fields["accountId"], &account) != nil || !ids.IsValid(account, "acc")) {
		return "", "", errPrecondition
	}
	canonical, err := ioriclient.NormalizeOrigin(fileOrigin)
	if err != nil || canonical != origin {
		return "", "", errPrecondition
	}
	return precondition, account, nil
}

func mutationExitCode(err error) int {
	switch {
	case errors.Is(err, cliintent.ErrIdentityMismatch):
		return 3
	case errors.Is(err, errSavedConflict), errors.Is(err, errWorkloadStateBase), errors.Is(err, errCopyConflict),
		errors.Is(err, errCopyBaseChanged), errors.Is(err, errDeployBaseChanged), errors.Is(err, errFirstApplyConflict):
		return 6
	case errors.Is(err, errPrecondition), errors.Is(err, errResumeSource), errors.Is(err, errUnsupportedKind),
		errors.Is(err, errRollbackPlan), errors.Is(err, errPromotionPlan), errors.Is(err, errWorkloadState), errors.Is(err, errCopyInput),
		errors.Is(err, errDeployIntentExists),
		errors.Is(err, cliintent.ErrExists), errors.Is(err, cliintent.ErrNotFound), errors.Is(err, cliintent.ErrUnsafeFile),
		errors.Is(err, cliintent.ErrInvalidRecord), errors.Is(err, cliintent.ErrBodyMismatch),
		errors.Is(err, cliintent.ErrIntegrity), errors.Is(err, errVaultValues), errors.Is(err, errVaultWait),
		errors.Is(err, errReservationWait), errors.Is(err, errAssignmentWait):
		return 2
	default:
		return cliwait.ExitCode(err)
	}
}

func writeMutationResult(stdout io.Writer, result mutationResult, status *ioriv1.RevisionStatus) error {
	operation, err := commandJSON(result.operation)
	if err != nil {
		return err
	}
	var statusJSON json.RawMessage
	if status != nil {
		statusJSON, err = commandJSON(status)
		if err != nil {
			return err
		}
	}
	return json.NewEncoder(stdout).Encode(struct {
		Operation json.RawMessage `json:"operation"`
		Revision  string          `json:"revision"`
		Status    json.RawMessage `json:"status,omitempty"`
	}{Operation: operation, Revision: strconv.FormatInt(result.receipt.GetRevision(), 10), Status: statusJSON})
}
