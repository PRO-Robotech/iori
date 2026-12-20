// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"strconv"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func writeStatus(out io.Writer, format string, status *ioriv1.RevisionStatus) error {
	if format == "json" {
		return writeResult(out, "status", status)
	}
	table := resourceTable{header: []string{"ENV ID", "REVISION", "STATE", "RESULT", "REASON"}}
	row := []string{
		status.GetAddress().GetEnvironmentId(), statusRevision(status.GetRevision()),
		status.GetState(), status.GetResult(), statusReason(status),
	}
	if format == "wide" {
		table.header = append(table.header, "DESIRED REVISION", "NEXT ACTION", "EVALUATED")
		row = append(row, statusRevision(status.GetDesiredRevision()), status.GetNextAction(), catalogCreated(status.GetEvaluatedAt()))
	}
	table.add(row...)
	return table.write(out, format)
}

func statusRevision(revision int64) string {
	if revision <= 0 {
		return ""
	}
	return strconv.FormatInt(revision, 10)
}

func statusReason(status *ioriv1.RevisionStatus) string {
	if status.GetResult() == "ready" {
		return ""
	}
	if observation := status.GetLastObservation(); observation != nil && observation.GetSpecRevision() != status.GetRevision() {
		return ""
	}
	// The status client validates the projection but does not validate
	// diagnostic strings. Display only codes also recognized by describe.
	for _, diagnostic := range status.GetDiagnostics() {
		if code := diagnostic.GetCode(); describeDiagnosticGuidance(code) != "" {
			return code
		}
	}
	return ""
}

func writeOperation(out io.Writer, format string, op *operation.Operation) error {
	if format == "json" {
		return writeResult(out, "operation get", op)
	}
	// GetOperation validates the exact ID and one of the supported, completed
	// receipt types. Only project typed receipt fields and fixed action names.
	response, err := op.GetResponse().UnmarshalNew()
	if err != nil {
		return errors.New("cannot decode the Iori operation receipt")
	}
	var action, target, envID, revision, result string
	switch receipt := response.(type) {
	case *ioriv1.ReplaceSpecReceipt:
		action, envID = "replace_spec", receipt.GetAddress().GetEnvironmentId()
		target, revision, result = "env/"+envID, statusRevision(receipt.GetRevision()), receipt.GetResult()
	case *ioriv1.ApplicationReservationReceipt:
		action, envID = "reserve_application", receipt.GetInitialEnvironment().GetEnvironmentId()
		target = "app/" + receipt.GetApplication().GetApplicationId()
	case *ioriv1.EnvironmentReservationReceipt:
		action, envID = "reserve_environment", receipt.GetEnvironment().GetEnvironmentId()
		target = "env/" + envID
	case *ioriv1.EnvironmentDeletionReceipt:
		action, envID = "delete_environment_reservation", receipt.GetEnvironment().GetEnvironmentId()
		target, result = "env/"+envID, receipt.GetResult()
		if receipt.GetRevision() > 0 {
			action, revision = "delete_environment", statusRevision(receipt.GetRevision())
		}
	case *ioriv1.RegistrationReceipt:
		action, envID, result = "confirm_registration", receipt.GetAddress().GetEnvironmentId(), receipt.GetResult()
		target = "app/" + receipt.GetAddress().GetApplicationId()
		if envID != "" {
			target = "env/" + envID
		}
	case *ioriv1.AssignmentReceipt:
		action, envID, result = "assign_controller", receipt.GetAddress().GetEnvironmentId(), receipt.GetResult()
		target = "env/" + envID
	case *ioriv1.WorkloadEnrollmentReceipt:
		action, result = "enroll_workload_identity", receipt.GetResult()
		target = "app/" + receipt.GetApplication().GetApplicationId()
	case *ioriv1.VaultItemMutationReceipt:
		item := receipt.GetItem()
		action, envID, result = "write_vault_item", item.GetAddress().GetEnvironmentId(), receipt.GetResult()
		target = item.GetKind() + "/" + item.GetId()
	case *ioriv1.VaultItemRegistrationReceipt:
		action, envID = "confirm_vault_registration", receipt.GetAddress().GetEnvironmentId()
		target = receipt.GetKind() + "/" + receipt.GetItemId()
	default:
		return errors.New("unsupported Iori operation receipt")
	}

	table := resourceTable{header: []string{"OPERATION ID", "STATUS", "ACTION", "TARGET", "REVISION"}}
	row := []string{op.GetId(), "succeeded", action, target, revision}
	if format == "wide" {
		table.header = append(table.header, "ENV ID", "RESULT", "UPDATED")
		row = append(row, envID, result, catalogCreated(op.GetModifiedAt()))
	}
	table.add(row...)
	return table.write(out, format)
}
