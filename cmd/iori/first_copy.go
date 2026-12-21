// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/clispec"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func prepareFirstCopy(ctx context.Context, client *ioriclient.Client, cmd command, app *ioriv1.Application,
) (environmentDeployment, cliintent.Source, ioriclient.ResponseMeta, error) {
	manifest := environmentDeployment{application: app.GetName(), environment: cmd.reservation.Input().Name}
	env, revision, meta, err := readCopySource(ctx, client, cmd)
	if err != nil {
		return manifest, cliintent.Source{}, meta, err
	}
	if env.GetApplicationId() == app.GetId() && env.GetName() == manifest.environment {
		return manifest, cliintent.Source{}, meta, fmt.Errorf("%w. Choose a name different from the source environment", errFirstApplyConflict)
	}
	source := cliintent.Source{
		SpecPath: cmd.copy.connections,
		Copy: &cliintent.CopySource{
			Address: copyTarget(env), Revision: cmd.sourceRevision, Digest: revision.Digest,
			ReuseImage: cmd.copy.reuseImage, CopyCommand: cmd.copy.copyCommand,
		},
	}
	manifest.spec, err = firstCopyDeclaration(revision.Spec, source, app.GetAccountId(), app.GetId())
	return manifest, source, meta, err
}

func firstCopyDeclaration(original *ioriv1.ApplicationSpec, source cliintent.Source, account, app string,
) (*ioriv1.ApplicationSpec, error) {
	if copyHasDatabaseMigration(original) {
		return nil, fmt.Errorf("%w. Use copy --to --reserve-only, then copy --into --out-file with a new runKey and explicit databaseMigration in --connections. Save the Job before its first controller assignment and obtain a new database migration approval", errCopyInput)
	}
	if err := firstCopyDependencies(original); err != nil {
		return nil, err
	}
	for _, component := range original.GetComponents() {
		if component.GetSuspended() {
			return nil, fmt.Errorf("%w. Choose a running declaration revision or prepare the suspended copy with copy --into", errCopyInput)
		}
	}
	var connections *ioriv1.ApplicationSpec
	if source.SpecPath != "" {
		var err error
		connections, err = readSpec(source.SpecPath)
		if err != nil {
			return nil, fmt.Errorf("%w. Read --connections as an Iori declaration", errCopyInput)
		}
		if err := firstCopyDependencies(connections); err != nil {
			return nil, err
		}
	}
	declaration, err := clispec.Copy(original, connections, clispec.CopyOptions{
		AccountID: account, ApplicationID: app,
		ReuseImage: source.Copy.ReuseImage, CopyCommand: source.Copy.CopyCommand,
	})
	if err != nil {
		return nil, fmt.Errorf("%w. %s", errCopyInput, err)
	}
	return declaration, nil
}

func firstCopyDependencies(declaration *ioriv1.ApplicationSpec) error {
	var dependencies []string
	if len(declaration.GetDatabaseRequests()) != 0 {
		dependencies = append(dependencies, "PostgreSQL orders")
	}
	for _, component := range declaration.GetComponents() {
		if len(component.GetBindings()) != 0 {
			dependencies = append(dependencies, "Secret or Config bindings")
			break
		}
	}
	for _, component := range declaration.GetComponents() {
		if component.GetRoute() != nil {
			dependencies = append(dependencies, "explicit routes")
			break
		}
	}
	if len(dependencies) == 0 {
		return nil
	}
	return fmt.Errorf("%w. Prepare %s in the destination using copy --to --reserve-only, then copy --into --out-file. See help copy",
		errCopyInput, strings.Join(dependencies, ", "))
}

func resumeFirstCopy(ctx context.Context, client *ioriclient.Client, record cliintent.Record,
) (*ioriv1.ApplicationSpec, ioriclient.ResponseMeta, error) {
	original := record.Source.Copy
	cmd := command{sourceRevision: original.Revision, copy: copyOptions{sourceEnv: original.Address.EnvironmentID}}
	env, revision, meta, err := readCopySource(ctx, client, cmd)
	if err != nil {
		return nil, meta, err
	}
	if copyTarget(env) != original.Address || revision.Digest != original.Digest {
		return nil, meta, fmt.Errorf("%w. The source address or revision digest differs from the saved copy", errFirstApplyConflict)
	}
	declaration, err := firstCopyDeclaration(revision.Spec, record.Source, record.Target.AccountID, record.Target.ApplicationID)
	return declaration, meta, err
}

func (p firstApplyPlan) copyCommand(cmd command, confirm bool) string {
	from := p.source.Copy
	line := fmt.Sprintf("copy env/%s --revision %d --to app/%s --name %s",
		from.Address.EnvironmentID, from.Revision, p.appID, p.manifest.environment)
	if from.ReuseImage {
		line += " --reuse-image"
	}
	if from.CopyCommand {
		line += " --copy-command"
	}
	if path := p.source.SpecPath; path != "" {
		if !profileName.MatchString(path) {
			path = "FILE"
		}
		line += " --connections " + path
	}
	if cmd.timeout != cliwait.DefaultTimeout {
		line += " --timeout " + cmd.timeout.String()
	}
	if cmd.profile != "default" {
		line += " --profile " + cmd.profile
	}
	if confirm {
		return line + " --confirm-grant " + p.confirmation
	}
	return line + " --plan"
}
