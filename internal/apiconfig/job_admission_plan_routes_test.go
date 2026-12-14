// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestJobAdmissionPlanRoutesCoverIndependentNamespaceReservations(t *testing.T) {
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "stage"}
	scope := jobledger.Scope{InstallationID: "installation", OwnerID: "owner", TargetID: "job-target", Address: address}
	first := jobledger.Ticket{Scope: scope, ControllerID: "controller",
		Key: jobledger.Key{Address: address, ComponentID: "first"}}
	second := first
	second.Scope.Address.EnvironmentID = "production"
	second.Scope.TargetID = "prod-job-target"
	second.Key.Address = second.Scope.Address
	second.Key.ComponentID = "second"
	checked := make(map[string]int)
	routes := jobAdmissionPlanRoutes{
		{first.Scope, first.ControllerID, first.Key.ComponentID}: templateVerifierFunc(func(_ context.Context, ticket jobledger.Ticket, _ json.RawMessage) error {
			if ticket != first {
				t.Error("stage authority received a different reservation")
			}
			checked["stage"]++
			return nil
		}),
		{second.Scope, second.ControllerID, second.Key.ComponentID}: templateVerifierFunc(func(_ context.Context, ticket jobledger.Ticket, _ json.RawMessage) error {
			if ticket != second {
				t.Error("prod authority received a different reservation")
			}
			checked["production"]++
			return nil
		}),
	}
	for _, ticket := range []jobledger.Ticket{first, second} {
		if err := routes.VerifyRunTemplate(t.Context(), ticket, nil); err != nil {
			t.Fatal(err)
		}
	}
	crossScope := second
	crossScope.Key.ComponentID = first.Key.ComponentID
	if err := routes.VerifyRunTemplate(t.Context(), crossScope, nil); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("unknown protected plan route = %v", err)
	}
	if checked["stage"] != 1 || checked["production"] != 1 {
		t.Fatalf("wrong authority calls: %v", checked)
	}
}

type templateVerifierFunc func(context.Context, jobledger.Ticket, json.RawMessage) error

func (f templateVerifierFunc) VerifyRunTemplate(ctx context.Context, ticket jobledger.Ticket, raw json.RawMessage) error {
	return f(ctx, ticket, raw)
}
