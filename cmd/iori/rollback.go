// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/clispec"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errRollbackPlan = errors.New("cannot construct the Iori rollback")

func rollback(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, error) {
	view, meta, err := session.client.GetEnvironment(ctx, cmd.envID)
	result := mutationResult{meta: meta}
	if err != nil {
		return result, err
	}
	environment, base := view.GetEnvironment(), view.GetCurrent()
	if environment.GetRegistration() != "confirmed" || base.GetRevision() == 0 {
		return result, fmt.Errorf("%w (a confirmed environment with a current declaration is required)", errRollbackPlan)
	}
	if cmd.rollbackTo > base.GetRevision() {
		return result, fmt.Errorf("%w (selected revision %d exceeds base revision %d)", errRollbackPlan, cmd.rollbackTo, base.GetRevision())
	}
	address := &ioriv1.EnvironmentAddress{
		AccountId: environment.GetAccountId(), ProjectId: environment.GetProjectId(),
		ApplicationId: environment.GetApplicationId(), EnvironmentId: environment.GetId(),
	}
	historical, meta, err := session.client.GetSpecRevision(ctx, address.GetEnvironmentId(), cmd.rollbackTo)
	result.meta = meta
	if err != nil {
		return result, err
	}
	source := cliintent.RollbackSource{
		SelectedRevision: historical.GetRevision(), BaseRevision: base.GetRevision(), RuleVersion: clispec.RollbackRuleVersion,
	}
	spec, err := rollbackDeclaration(historical, base, source.RuleVersion)
	if err != nil {
		return result, err
	}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: view.GetWritePrecondition(), Spec: spec}
	journal, err := createSpecIntent(ctx, session, cmd.intentFile, cliintent.Rollback, address, input, cliintent.Source{Rollback: &source})
	if err != nil {
		return result, err
	}
	defer journal.Close()
	return applyIntent(ctx, session.client, journal, input, stderr)
}

func resumeRollback(ctx context.Context, client *ioriclient.Client, record cliintent.Record) (*ioriv1.ApplicationSpec, ioriclient.ResponseMeta, error) {
	source := record.Source.Rollback
	if source.RuleVersion != clispec.RollbackRuleVersion {
		return nil, ioriclient.ResponseMeta{}, fmt.Errorf("%w (unsupported saved rollback rule version)", errRollbackPlan)
	}
	environmentID := record.Target.EnvironmentID
	historical, meta, err := client.GetSpecRevision(ctx, environmentID, source.SelectedRevision)
	if err != nil {
		return nil, meta, err
	}
	base, meta, err := client.GetSpecRevision(ctx, environmentID, source.BaseRevision)
	if err != nil {
		return nil, meta, err
	}
	spec, err := rollbackDeclaration(historical, base, source.RuleVersion)
	return spec, meta, err
}

func rollbackDeclaration(historical, base *ioriv1.SpecSnapshot, version int) (*ioriv1.ApplicationSpec, error) {
	spec, err := clispec.Rollback(historical.GetSpec(), base.GetSpec(), version)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", errRollbackPlan, err)
	}
	return spec, nil
}
