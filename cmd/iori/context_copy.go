// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errCopySameEnvironment = errors.New("the copy source and destination resolve to the same environment. Choose another destination")

func copyUsesContext(options copyOptions) bool {
	return validContextName(options.sourceApp) || validContextName(options.sourceEnv) ||
		validContextName(options.targetEnv) || validContextName(options.destination.ApplicationID)
}

func resolveContextCopy(ctx context.Context, client *ioriclient.Client, scope contextScope, cmd *command,
) (ioriclient.ResponseMeta, error) {
	var meta ioriclient.ResponseMeta
	var err error
	sourceScope := scope
	if validContextName(cmd.copy.sourceApp) {
		cmd.copy.sourceApp, meta, err = resolveContextApplication(ctx, client, scope, cmd.copy.sourceApp)
		if err != nil {
			return meta, err
		}
		sourceScope.ApplicationID = cmd.copy.sourceApp
	}
	if validContextName(cmd.copy.sourceEnv) {
		if cmd.copy.sourceApp != "" && sourceScope.ApplicationID != cmd.copy.sourceApp {
			app, meta, err := client.GetApplication(ctx, cmd.copy.sourceApp)
			if err != nil {
				return meta, err
			}
			if !matchesContextScope(scope, app) || app.GetRegistration() != "confirmed" {
				return meta, errNamedMissing
			}
			sourceScope.ApplicationID = app.GetId()
		}
		cmd.copy.namedSource, meta, err = findContextEnvironment(ctx, client, sourceScope, cmd.copy.sourceEnv)
		if err != nil {
			return meta, err
		}
		cmd.copy.sourceEnv = cmd.copy.namedSource.GetId()
	}
	if validContextName(cmd.copy.targetEnv) {
		cmd.copy.namedTarget, meta, err = findContextEnvironment(ctx, client, scope, cmd.copy.targetEnv)
		if err != nil {
			return meta, err
		}
		cmd.copy.targetEnv = cmd.copy.namedTarget.GetId()
	}
	if cmd.copy.targetEnv != "" && cmd.copy.targetEnv == cmd.copy.sourceEnv {
		return meta, errCopySameEnvironment
	}
	if input := cmd.copy.destination; validContextName(input.ApplicationID) {
		input.ApplicationID, meta, err = resolveContextApplication(ctx, client, scope, input.ApplicationID)
		if err != nil {
			return meta, err
		}
		if err := prepareCopyReservation(cmd, input); err != nil {
			return meta, err
		}
	}
	return meta, nil
}

func matchesNamedCopy(selection, actual *ioriv1.Environment) bool {
	return selection == nil || (copyTarget(selection) == copyTarget(actual) && selection.GetName() == actual.GetName())
}
