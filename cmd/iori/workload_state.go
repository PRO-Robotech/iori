// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const workloadStateRuleVersion = 1

var errWorkloadState = errors.New("Iori stop and start require one ordinary web or worker in a confirmed environment")
var errWorkloadStateBase = errors.New("Iori workload revision changed")

func parseWorkloadState(cmd *command, flags *commandFlags, args []string) (command, error) {
	var suppliedEnv bool
	flags.Func("env", "environment ID or env/ENV_ID", func(value string) error {
		if suppliedEnv {
			return errors.New("specify the environment once")
		}
		suppliedEnv, cmd.envID = true, resourceArgument("env", value)
		return nil
	})
	flags.StringVar(&cmd.revision, "revision", "", "require this current revision")
	flags.StringVar(&cmd.intentFile, "intent-file", "", "mutation recovery file")
	flags.BoolVar(&cmd.wait, "wait", true, "wait for the committed revision to converge")
	flags.DurationVar(&cmd.timeout, "timeout", cliwait.DefaultTimeout, "wait timeout")
	names, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	if len(names) > 0 {
		if suppliedEnv {
			return *cmd, flags.argumentError("use either a positional environment reference or --env")
		}
		cmd.envID = positionalEnvironmentID(names)
	}
	if !jwsv1.ValidEnvironmentID(cmd.envID) {
		return *cmd, flags.argumentError("specify one environment as env/ENV_ID, env ENV_ID or --env ENV_ID")
	}
	if cmd.timeout < 0 {
		return *cmd, flags.argumentError("--timeout must be nonnegative")
	}
	var emptyFlag bool
	flags.Visit(func(f *flag.Flag) {
		if (f.Name == "intent-file" || f.Name == "revision") && f.Value.String() == "" {
			emptyFlag = true
		}
	})
	if emptyFlag {
		return *cmd, flags.argumentError("--intent-file and --revision require a value")
	}
	if cmd.revision != "" {
		cmd.revision = resourceArgument("revision", cmd.revision)
		if parseRevisionNumber(cmd.revision) == 0 {
			return *cmd, flags.argumentError("invalid Iori revision")
		}
	}
	return *cmd, nil
}

func changeWorkloadState(ctx context.Context, session profileSession, cmd command, stderr io.Writer) (mutationResult, error) {
	view, meta, err := session.client.GetEnvironment(ctx, cmd.envID)
	result := mutationResult{meta: meta}
	if err != nil {
		return result, err
	}
	env, base := view.GetEnvironment(), view.GetCurrent()
	if env.GetRegistration() != "confirmed" || base.GetRevision() <= 0 {
		return result, errWorkloadState
	}
	if cmd.revision != "" && parseRevisionNumber(cmd.revision) != base.GetRevision() {
		return result, fmt.Errorf("%w (current revision is %d, expected %s)", errWorkloadStateBase, base.GetRevision(), cmd.revision)
	}
	kind := cliintent.Kind(cmd.name)
	declaration, err := workloadStateDeclaration(base, kind == cliintent.Stop)
	if err != nil {
		return result, err
	}
	address := &ioriv1.EnvironmentAddress{AccountId: env.GetAccountId(), ProjectId: env.GetProjectId(),
		ApplicationId: env.GetApplicationId(), EnvironmentId: env.GetId()}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: view.GetWritePrecondition(), Spec: declaration}
	source := cliintent.Source{WorkloadState: &cliintent.WorkloadStateSource{BaseRevision: base.GetRevision(), RuleVersion: workloadStateRuleVersion}}
	journal, err := createSpecIntent(ctx, session, cmd.intentFile, kind, address, input, source)
	if err != nil {
		return result, err
	}
	defer journal.Close()
	return applyIntent(ctx, session, journal, input, stderr)
}

func resumeWorkloadState(ctx context.Context, client *ioriclient.Client, record cliintent.Record) (*ioriv1.ApplicationSpec, ioriclient.ResponseMeta, error) {
	source := record.Source.WorkloadState
	if source == nil || source.RuleVersion != workloadStateRuleVersion {
		return nil, ioriclient.ResponseMeta{}, errResumeSource
	}
	base, meta, err := client.GetSpecRevision(ctx, record.Target.EnvironmentID, source.BaseRevision)
	if err != nil {
		return nil, meta, err
	}
	declaration, err := workloadStateDeclaration(base, record.Kind == cliintent.Stop)
	return declaration, meta, err
}

func workloadStateDeclaration(base *ioriv1.SpecSnapshot, suspended bool) (*ioriv1.ApplicationSpec, error) {
	declaration := base.GetSpec()
	components := declaration.GetComponents()
	if len(components) != 1 || components[0].GetRoute() != nil ||
		(components[0].GetKind() != "web" && components[0].GetKind() != "worker") {
		return nil, errWorkloadState
	}
	current, err := spec.NormalizeV1(declaration, base.GetNormalizationVersion())
	if err != nil || current.Digest != base.GetSpecDigest() || !proto.Equal(current.Spec, declaration) {
		return nil, errResumeSource
	}
	declaration = proto.CloneOf(declaration)
	declaration.Components[0].Suspended = suspended
	return declaration, nil
}
