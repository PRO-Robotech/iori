// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// ConfirmationClient confirms current Effect admission under the installed
// owner credentials for the previously authenticated reservation.
type ConfirmationClient interface {
	Confirm(ctx context.Context, opening, reservation string, step uint16, selector string) error
}

// LateObservationAuthority passes the authenticated observation to the
// installed confirmation client inside the Effect owner's physical bracket.
type LateObservationAuthority struct {
	client     ConfirmationClient
	key        workloadfence.Key
	controller string
	metadata   bool
}

var _ workloadfence.ScopedObservationAuthority = (*LateObservationAuthority)(nil)

func NewLateObservationAuthority(client ConfirmationClient, key workloadfence.Key, controller string) (*LateObservationAuthority, error) {
	return newLateObservationAuthority(client, key, controller, false)
}

// NewProjectionMetadataLateObservationAuthority uses the installed metadata
// Effect slot to confirm only reads opened for this phase.
func NewProjectionMetadataLateObservationAuthority(client ConfirmationClient, key workloadfence.Key,
	controller string,
) (*LateObservationAuthority, error) {
	return newLateObservationAuthority(client, key, controller, true)
}

func newLateObservationAuthority(client ConfirmationClient, key workloadfence.Key, controller string,
	metadata bool,
) (*LateObservationAuthority, error) {
	if client == nil || !validOwnerKey(key) || !jwsv1.ValidID(controller) {
		return nil, ErrConfig
	}
	return &LateObservationAuthority{client: client, key: key, controller: controller, metadata: metadata}, nil
}

func (a *LateObservationAuthority) AuthorizeScopedObservation(ctx context.Context, key workloadfence.Key, pair workloadfence.Pair,
	controller string, state workloadfence.FenceState) error {
	permit, ok := checkedPermitFromContext(ctx)
	if a == nil || a.client == nil || !ok || ctx.Err() != nil || !time.Now().Before(permit.deadline) {
		return workloadfence.ErrUnavailable
	}
	if key != a.key || key != permit.key || pair != permit.pair ||
		controller != a.controller || controller != permit.controller || state != workloadfence.Open || permit.metadata != a.metadata {
		return workloadfence.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, permit.deadline)
	defer cancel()
	if ctx.Err() != nil {
		return workloadfence.ErrUnavailable
	}
	if err := a.client.Confirm(ctx, permit.Opening, permit.Reservation, permit.Step, permit.SelectorDigest); err != nil ||
		ctx.Err() != nil || !time.Now().Before(permit.deadline) {
		return workloadfence.ErrUnavailable
	}
	return nil
}
