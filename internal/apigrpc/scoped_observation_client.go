// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const (
	observationOwnerRequestLimit                 = 512 << 10
	observationOwnerResponseLimit                = 32 << 10
	projectionMetadataEffectConfirmTimingMessage = "Iori projection metadata Effect Confirm timing"
)

// ObservationOwnerClientConfig закрепляет приватный Iori и установленный слот.
// Credential читает исходный bearer владельца для приватной аудитории Iori.
type ObservationOwnerClientConfig struct {
	Owner      ownerhttp.Config
	Slot       string
	Credential func(context.Context) (string, error)
}

type ObservationOwnerClient struct {
	claim, confirm *ownerhttp.Client
	slot           string
	credential     func(context.Context) (string, error)
	timeout        time.Duration
	metadata       bool
}

func NewObservationOwnerClient(config ObservationOwnerClientConfig) (*ObservationOwnerClient, error) {
	return newObservationOwnerClient(config, ObservationClaimPath, ObservationConfirmPath)
}

// NewProjectionMetadataOwnerClient serves only the dedicated Projection metadata
// lifecycle. The server reserves both paths for enrolled owner roles.
func NewProjectionMetadataOwnerClient(config ObservationOwnerClientConfig) (*ObservationOwnerClient, error) {
	return newObservationOwnerClient(config, ProjectionMetadataClaimPath, ProjectionMetadataConfirmPath)
}

func newObservationOwnerClient(config ObservationOwnerClientConfig, claimPath, confirmPath string) (*ObservationOwnerClient, error) {
	if !jwsv1.ValidID(config.Slot) || config.Credential == nil {
		return nil, ownerhttp.ErrInvalidConfig
	}
	pinned := config.Owner
	pinned.RequireHTTP2 = true
	pinned.RequestLimit = observationOwnerRequestLimit
	pinned.ResponseLimit = observationOwnerResponseLimit
	pinned.Path = claimPath
	claim, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	pinned.Path = confirmPath
	confirm, err := ownerhttp.New(pinned)
	if err != nil {
		return nil, err
	}
	return &ObservationOwnerClient{claim: claim, confirm: confirm, slot: config.Slot,
		credential: config.Credential, timeout: pinned.Timeout, metadata: confirmPath == ProjectionMetadataConfirmPath}, nil
}

// Claim резервирует шаг и получает квитанцию для текущего чтения.
func (c *ObservationOwnerClient) Claim(ctx context.Context, opening string, step uint16, selector string,
	predecessors []workloadobservation.ObservationOutcome) (string, error) {
	if c == nil || c.claim == nil || ctx == nil ||
		!validObservationOwnerRequest(opening, step, selector) || len(predecessors) >= int(step) {
		return "", ownerhttp.ErrInvalidRequest
	}
	request, err := json.Marshal(ObservationClaimRequest{Slot: c.slot, Opening: opening, Step: step,
		Selector: selector, Predecessors: predecessors})
	if err != nil || len(request) > observationOwnerRequestLimit {
		return "", ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	bearer, err := c.credential(ctx)
	if err != nil || ctx.Err() != nil {
		return "", ownerhttp.ErrUnavailable
	}
	response, err := c.claim.PostAuthorized(ctx, request, bearer)
	if err != nil {
		return "", err
	}
	var reply ObservationClaimReply
	if json.Unmarshal(response, &reply) != nil || reply.Reservation == "" {
		return "", ownerhttp.ErrInvalidResponse
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(response, canonical) {
		return "", ownerhttp.ErrInvalidResponse
	}
	if ctx.Err() != nil {
		return "", ownerhttp.ErrUnavailable
	}
	return reply.Reservation, nil
}

// Confirm проверяет текущий допуск к зарезервированному шагу.
func (c *ObservationOwnerClient) Confirm(ctx context.Context, opening, reservation string, step uint16, selector string) (err error) {
	if c == nil || c.confirm == nil || ctx == nil || reservation == "" || len(reservation) > observationOwnerResponseLimit ||
		!validObservationOwnerRequest(opening, step, selector) {
		return ownerhttp.ErrInvalidRequest
	}
	request, err := json.Marshal(ObservationConfirmRequest{Slot: c.slot, Opening: opening, Step: step,
		Selector: selector, Reservation: reservation})
	if err != nil || len(request) > observationOwnerRequestLimit {
		return ownerhttp.ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var timing *workloadobservation.ProjectionMetadataTiming
	if c.metadata && slog.Default().Enabled(ctx, slog.LevelInfo) {
		timing = workloadobservation.NewProjectionMetadataTiming(ctx)
		timing.Enter("credential")
		defer func() {
			timing.Log(ctx, projectionMetadataEffectConfirmTimingMessage, err,
				slog.String("role", "effect"), slog.String("modality", "client"), slog.Int("step", int(step)))
		}()
	}
	bearer, err := c.credential(ctx)
	if err != nil || ctx.Err() != nil {
		return ownerhttp.ErrUnavailable
	}
	timing.Enter("authenticated_transport")
	return c.confirm.PostAuthorizedNoContent(ctx, request, bearer)
}

func validObservationOwnerRequest(opening string, step uint16, selector string) bool {
	return opening != "" && len(opening) <= observationOwnerResponseLimit &&
		step > 0 && step <= walauthority.MaxObservationSteps && workloaddelivery.ValidMaterialDigest(selector)
}
