// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

type jobAdmissionPlanRoute struct {
	ProjectID     string    `json:"projectId"`
	ApplicationID string    `json:"applicationId"`
	EnvironmentID string    `json:"environmentId"`
	OwnerID       string    `json:"ownerId"`
	TargetID      string    `json:"targetId"`
	ControllerID  string    `json:"controllerId"`
	ComponentID   string    `json:"componentId"`
	Connection    ReadOwner `json:"connection"`
}

type jobAdmissionPlanKey struct {
	scope                     jobledger.Scope
	controllerID, componentID string
}

type jobAdmissionPlanRoutes map[jobAdmissionPlanKey]jobadmission.RunTemplateVerifier

func (routes jobAdmissionPlanRoutes) VerifyRunTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage) error {
	key := jobAdmissionPlanKey{ticket.Scope, ticket.ControllerID, ticket.Key.ComponentID}
	verifier := routes[key]
	if verifier == nil {
		return jobledger.ErrDenied
	}
	return verifier.VerifyRunTemplate(ctx, ticket, raw)
}

func (routes jobAdmissionPlanRoutes) VerifyTrustedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	ticket := entry.Ticket
	key := jobAdmissionPlanKey{ticket.Scope, ticket.ControllerID, ticket.Key.ComponentID}
	verifier, ok := routes[key].(jobadmission.TrustedRunTemplateVerifier)
	if !ok {
		return jobledger.ErrDenied
	}
	return verifier.VerifyTrustedRunTemplate(ctx, entry, raw)
}

func (routes jobAdmissionPlanRoutes) VerifyActivatedRunTemplate(ctx context.Context, entry jobledger.Entry, raw json.RawMessage) error {
	ticket := entry.Ticket
	key := jobAdmissionPlanKey{ticket.Scope, ticket.ControllerID, ticket.Key.ComponentID}
	verifier, ok := routes[key].(jobadmission.ActivatedRunTemplateVerifier)
	if !ok {
		return jobledger.ErrDenied
	}
	return verifier.VerifyActivatedRunTemplate(ctx, entry, raw)
}

func (cfg jobEffectConfiguration) loadAdmissionPlanRoutes(budget time.Duration, peers []string) (_ jobAdmissionPlanRoutes, _ func(), err error) {
	routes := make(jobAdmissionPlanRoutes, len(cfg.Webhook.PlanAuthorities))
	var closeSteps []func()
	cleanup := func() {
		for _, close := range closeSteps {
			close()
		}
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	reserved := slices.Clone(peers)
	for _, route := range cfg.Webhook.PlanAuthorities {
		if !slices.Contains(reserved, route.Connection.PeerURI) {
			reserved = append(reserved, route.Connection.PeerURI)
		}
	}
	for _, route := range cfg.Webhook.PlanAuthorities {
		scope := jobledger.Scope{InstallationID: cfg.InstallationID, OwnerID: route.OwnerID, TargetID: route.TargetID,
			Address: store.Address{AccountID: cfg.Slot.AccountID, ProjectID: route.ProjectID, ApplicationID: route.ApplicationID,
				EnvironmentID: route.EnvironmentID}}
		key := jobAdmissionPlanKey{scope, route.ControllerID, route.ComponentID}
		if routes[key] != nil || !jwsv1.ValidID(route.OwnerID) || !jwsv1.ValidID(route.TargetID) ||
			!jwsv1.ValidID(route.ControllerID) || !jwsv1.ValidID(route.ProjectID) || !jwsv1.ValidID(route.ComponentID) ||
			!jwsv1.ValidApplicationID(route.ApplicationID) || !jwsv1.ValidEnvironmentID(route.EnvironmentID) {
			return nil, nil, errors.New("invalid or duplicate protected namespace Job plan route")
		}
		client, err := loadProtectedJobPlanClient(route.Connection, budget, reserved)
		if err != nil {
			return nil, nil, err
		}
		routes[key] = client
		closeSteps = append(closeSteps, client.Close)
	}
	return routes, cleanup, nil
}
