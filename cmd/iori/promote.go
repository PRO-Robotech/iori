// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/clispec"
	"github.com/PRO-Robotech/iori/internal/cliwait"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errPromotionPlan = errors.New("cannot construct the Iori promotion")

func validPromotionEnvironmentID(id string) bool {
	body, ok := strings.CutPrefix(id, "ien-")
	return ok && ids.IsValid("ien"+body, "ien")
}

func promote(ctx context.Context, session profileSession, cmd command, targetSpec *ioriv1.ApplicationSpec, stderr io.Writer) (mutationResult, error) {
	historical, meta, err := session.client.GetSpecRevision(ctx, cmd.fromEnv, cmd.sourceRevision)
	result := mutationResult{meta: meta}
	if err != nil {
		return result, err
	}
	sourceSpec := historical.GetSpec()
	if err := clispec.CheckPromotion(sourceSpec, targetSpec); err != nil {
		return result, fmt.Errorf("%w (%s)", errPromotionPlan, err)
	}
	view, meta, err := session.client.GetEnvironment(ctx, cmd.envID)
	result.meta = meta
	if err != nil {
		return result, err
	}
	environment := view.GetEnvironment()
	if environment.GetRegistration() != "confirmed" {
		return result, fmt.Errorf("%w (a confirmed target environment is required)", errPromotionPlan)
	}
	target := &ioriv1.EnvironmentAddress{
		AccountId: environment.GetAccountId(), ProjectId: environment.GetProjectId(),
		ApplicationId: environment.GetApplicationId(), EnvironmentId: environment.GetId(),
	}
	input := &ioriv1.ReplaceSpecInput{WritePrecondition: view.GetWritePrecondition(), Spec: targetSpec}
	timeout := cmd.timeout
	if timeout == 0 {
		timeout = cliwait.DefaultTimeout
	}
	sourceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sourceDeadline, _ := sourceCtx.Deadline()
	for {
		confirmed, err := cliwait.ReadReady(sourceCtx, session.client, cmd.fromEnv, cmd.sourceRevision)
		result.meta = confirmed.Meta
		if err == nil {
			promotion, err := promotionEvidence(sourceSpec, confirmed.Status)
			if err != nil {
				return result, err
			}
			source := cliintent.Source{SpecPath: cmd.specFile, Promotion: promotion}
			// Create checks the deadline before publication. Expiration leaves
			// the path available for another observation of this revision.
			staging, cancelStaging := context.WithDeadline(sourceCtx, confirmed.FreshUntil)
			journal, err := createSpecIntent(staging, session, cmd.intentFile, cliintent.Promote, target, input, source)
			cancelStaging()
			if err == nil {
				defer journal.Close()
				return applyIntent(ctx, session.client, journal, input, stderr)
			}
			if !errors.Is(err, context.DeadlineExceeded) || sourceCtx.Err() != nil || !confirmed.FreshUntil.Before(sourceDeadline) {
				return result, err
			}
		} else if !errors.Is(err, cliwait.ErrReadyExpired) {
			if confirmed.Status != nil {
				return result, fmt.Errorf("Iori promotion source is %s (%w)", confirmed.Status.GetState(), err)
			}
			return result, err
		}
		select {
		case <-sourceCtx.Done():
			return result, sourceCtx.Err()
		case <-time.After(cliwait.DefaultPollInterval):
		}
	}
}

func promotionEvidence(source *ioriv1.ApplicationSpec, status *ioriv1.RevisionStatus) (*cliintent.PromotionSource, error) {
	last, verified := status.GetLastObservation(), status.GetLastVerified()
	definitions := source.GetComponents()
	if len(last.GetComponents()) != len(definitions) || len(verified.GetComponents()) != len(definitions) {
		return nil, cliwait.ErrInvalidStatus
	}
	latestComponents, verifiedComponents := observedComponents(last), observedComponents(verified)
	components := make([]cliintent.PromotionComponent, 0, len(definitions))
	for _, definition := range definitions {
		id, kind := definition.GetComponentId(), definition.GetKind()
		image, err := spec.ParseImage(definition.GetImage())
		if err != nil || !matchesPromotionComponent(definition, latestComponents[id], image.Digest) ||
			!matchesPromotionComponent(definition, verifiedComponents[id], image.Digest) {
			return nil, cliwait.ErrInvalidStatus
		}
		if kind == "web" || kind == "worker" {
			components = append(components, cliintent.PromotionComponent{ID: id, Kind: kind, Digest: image.Digest})
		}
	}
	return &cliintent.PromotionSource{
		Address: cliintent.TargetFrom(status.GetAddress()), Revision: status.GetRevision(),
		AssignmentGeneration: status.GetCurrentAssignmentGeneration(), EvaluatedAt: status.GetEvaluatedAt().AsTime(),
		ObservedAt: last.GetObservedAt().AsTime(), ReportOperationID: last.GetReportOperationId(), Components: components,
	}, nil
}

func observedComponents(observation *ioriv1.UserObservation) map[string]*ioriv1.ComponentStatus {
	components := make(map[string]*ioriv1.ComponentStatus, len(observation.GetComponents()))
	for _, component := range observation.GetComponents() {
		components[component.GetComponentId()] = component
	}
	return components
}

func matchesPromotionComponent(definition *ioriv1.ComponentSpec, observed *ioriv1.ComponentStatus, digest string) bool {
	if observed.GetKind() != definition.GetKind() || observed.GetExpectedImageDigest() != digest ||
		(observed.GetRoute() == nil) != (definition.GetRoute() == nil) || observed.GetRunKey() != definition.GetRunKey() {
		return false
	}
	switch definition.GetKind() {
	case "web", "worker":
		wanted := definition.GetReplicas()
		return wanted >= 1 && wanted <= 50 && observed.RequestedReplicas != nil && observed.MatchingReadyReplicas != nil &&
			observed.GetRequestedReplicas() == wanted && observed.GetMatchingReadyReplicas() >= wanted
	default:
		return true
	}
}
