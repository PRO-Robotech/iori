// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type adminDatabaseVersionReader func(ctx context.Context, savedVersion string) (string, error)

func databaseSourceForRequest(view *ioriv1.EnvironmentView, requestID string) string {
	for _, target := range view.GetDatabaseOrderTargets() {
		if target.GetRequestId() == requestID {
			return target.GetSourceId()
		}
	}
	return ""
}

func (target adminWorkloadTarget) recoverDatabaseVersion(ctx context.Context, iori *ioriclient.Client,
	kaname *ioriclient.ChildRegistrationClient, subject, requestID, bindingID, savedVersion string, diagnostics io.Writer,
) (string, error) {
	assignment, err := readDatabaseGrantAssignment(ctx, iori, target.address)
	if err != nil {
		return "", err
	}
	scope := ioriclient.DatabaseRegistrationScope{
		Address: target.address, SourceID: target.grant.Targets[0].GetId(),
		ServiceAccountID: target.enrollment.GetServiceAccountId(), BindingID: bindingID,
	}
	version, err := kaname.ReadDatabaseRegistration(ctx, scope, subject)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		if ioriclient.ExitCode(err) == 3 {
			return "", fmt.Errorf("PostgreSQL registration read requires the current Kaname registration login at ACR 2: %w", err)
		}
		fmt.Fprintln(diagnostics, "PostgreSQL registration version is unavailable.", err)
		return "", nil
	}
	if savedVersion != "" && savedVersion != version {
		fmt.Fprintln(diagnostics, "PostgreSQL registration version is unavailable. Kaname returned a different version from the saved receipt.")
		return "", nil
	}

	// Recheck the same request-to-source pair and pinned live enrollment after
	// reading Kaname. A changed selection must never produce a database reference.
	view, _, err := iori.GetEnvironment(ctx, target.address.GetEnvironmentId())
	if err != nil {
		return "", fmt.Errorf("recheck the current Iori Environment for the PostgreSQL grant: %w", err)
	}
	environment := view.GetEnvironment()
	if environment.GetRegistration() != "confirmed" || environment.GetId() != target.address.GetEnvironmentId() ||
		environment.GetAccountId() != target.address.GetAccountId() || environment.GetProjectId() != target.address.GetProjectId() ||
		environment.GetApplicationId() != target.address.GetApplicationId() || databaseSourceForRequest(view, requestID) != scope.SourceID {
		return "", errors.New("the Iori Environment or its accepted PostgreSQL request changed during the binding check")
	}
	app := &ioriv1.ApplicationAddress{
		AccountId: target.address.GetAccountId(), ProjectId: target.address.GetProjectId(), ApplicationId: target.address.GetApplicationId(),
	}
	current, err := iori.ReadWorkloadEnrollment(ctx, app, target.enrollment.GetOperationId(), subject)
	if err != nil {
		return "", fmt.Errorf("recheck the current Iori workload enrollment for the PostgreSQL grant: %w", err)
	}
	if !proto.Equal(current, target.enrollment) {
		return "", errors.New("the Iori workload enrollment changed during the PostgreSQL binding check")
	}
	if assignment != nil {
		current, err := readDatabaseGrantAssignment(ctx, iori, target.address)
		if err != nil {
			return "", err
		}
		if !proto.Equal(current, assignment) {
			return "", errors.New("the Iori controller assignment changed during the PostgreSQL binding check")
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return version, nil
}

func readDatabaseGrantAssignment(ctx context.Context, iori *ioriclient.Client,
	address *ioriv1.EnvironmentAddress,
) (*ioriv1.AssignmentView, error) {
	assignment, meta, err := iori.GetControllerAssignment(ctx, address.GetEnvironmentId())
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		// The grant works under the user's current permissions and on
		// installations without the controller assignment API.
		if ioriclient.ExitCode(err) == 4 || meta.HTTPStatus == http.StatusNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("read the current Iori controller assignment for the PostgreSQL grant: %w", err)
	}
	if !proto.Equal(assignment.GetAddress(), address) {
		return nil, errors.New("the Iori controller assignment belongs to a different Environment")
	}
	return assignment, nil
}
