// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ScopedObservationGuard binds a trusted delivery proof and the Guard's
// private admission to one installed observation slot.
type ScopedObservationGuard struct {
	SlotID      string
	Profile     apigrpc.ControllerProfile
	PodStep     uint16
	Coordinator workloadobservation.GuardCoordinatorConfig
	Proofs      *workloadgrant.Verifier
}

type guardTargetReader struct {
	controller   *service.Controller
	controllerID string
	account      string
}

func (r guardTargetReader) BoundController() (string, string) { return r.controllerID, r.account }

func (r guardTargetReader) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	// Use the authenticated ingress attempt and the ordinary GetTarget path,
	// including its request quota and live IAM decision.
	return r.controller.GetTarget(ctx, &ioriv1.GetTargetRequest{EnvironmentId: environmentID})
}

func installScopedObservationGuards(controller *service.Controller, configured []apigrpc.ScopedObservationSlot,
	guards []ScopedObservationGuard,
) ([]apigrpc.ScopedObservationSlot, error) {
	if len(guards) == 0 {
		return configured, nil
	}
	slots := slices.Clone(configured)
	for _, guard := range guards {
		matches := func(slot apigrpc.ScopedObservationSlot) bool { return slot.ID == guard.SlotID }
		index := slices.IndexFunc(slots, matches)
		if index < 0 || slices.ContainsFunc(slots[index+1:], matches) || slots[index].Guard != nil ||
			guard.Proofs == nil || guard.Coordinator.Targets != nil {
			return nil, errors.New("Guard requires one installed scoped observation slot and signed proof verifier")
		}
		slot := &slots[index]
		pin := guard.Coordinator
		pin.Targets = guardTargetReader{controller: controller, controllerID: pin.ControllerID, account: pin.Key.Address.AccountID}
		coordinator, err := workloadobservation.NewGuardCoordinator(pin)
		if err != nil {
			return nil, err
		}
		proofs, signer, openings := guard.Proofs, slot.Signer, slot.Openings
		if signer == nil || openings == nil {
			return nil, errors.New("Guard slot requires an installed opening issuer")
		}
		slot.Guard = &apigrpc.ScopedGuardSlot{
			Profile: guard.Profile,
			PodStep: guard.PodStep,
			Begin: func(ctx context.Context, proof string) (workloadobservation.GuardOpenings, error) {
				metadata, err := proofs.VerifySignedMetadata(time.Now(), proof)
				if err != nil {
					return workloadobservation.GuardOpenings{}, apigrpc.ErrObservationGuardDenied
				}
				opened, err := coordinator.BeginSigned(ctx, metadata, signer)
				if errors.Is(err, walauthority.ErrObservationInvalid) {
					err = apigrpc.ErrObservationGuardDenied
				}
				return opened, err
			},
			Seal: func(ctx context.Context, handle string, outcomes []workloadobservation.ObservationOutcome) (bool, error) {
				ok, err := coordinator.SealSigned(ctx, handle, openings, outcomes)
				if errors.Is(err, workloadobservation.ErrObservationOpening) || errors.Is(err, walauthority.ErrObservationInvalid) {
					return false, apigrpc.ErrObservationGuardDenied
				}
				return ok, err
			},
		}
	}
	return slots, nil
}

// ProjectionMetadataSlot holds the private enrollment and the fixed metadata
// observation graph. Only the installed controller supplies live admission.
type ProjectionMetadataSlot struct {
	Lifecycle apigrpc.ProjectionMetadataLifecycleSlot
	Graph     *workloadobservation.ObservationGraph
	Slots     uint8
	Selectors func(workloadobservation.ObservationTarget, workloadobservation.ProjectionMetadataRequest) ([]string, error)
}

func installProjectionMetadata(controller *service.Controller, verifier apigrpc.ControllerVerifier,
	confirm apigrpc.ScopedObservationAuthorize, configured []ProjectionMetadataSlot,
) (*apigrpc.ProjectionMetadataLifecycleHandler, error) {
	if len(configured) == 0 {
		return nil, nil
	}
	slots := make([]apigrpc.ProjectionMetadataLifecycleSlot, 0, len(configured))
	for _, entry := range configured {
		slot := entry.Lifecycle
		if slot.Participants == nil || slot.Participants.AuthorizeEffect != nil || slot.Coordinator != nil {
			return nil, errors.New("Projection metadata requires all installed participants and the normal controller admission")
		}
		participants := *slot.Participants
		participants.AuthorizeEffect = confirm
		targets := guardTargetReader{controller: controller, controllerID: slot.Target.ControllerID, account: slot.Target.Address.AccountID}
		coordinator, err := workloadobservation.NewProjectionMetadataCoordinator(workloadobservation.ProjectionMetadataCoordinatorConfig{
			Pin: slot.Target, ProfileID: slot.ProfileID, ProfileDigest: slot.ProfileDigest, Slots: entry.Slots,
			Targets: targets, Journal: participants.Journal, Graph: entry.Graph, Selectors: entry.Selectors, ConfirmSealedTarget: confirm,
		})
		if err != nil {
			return nil, err
		}
		slot.Participants, slot.Coordinator = &participants, coordinator
		slots = append(slots, slot)
	}
	return apigrpc.NewProjectionMetadataLifecycleHandler(verifier, slots)
}
