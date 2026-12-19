// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// A local, failed read-only check. Keep the snapshot out of the wire error
// and the controller log. Only Authority's verified target reader can set it.
type discoverySlotAdvance struct {
	seen *ioriv1.ControllerTarget
}

func (e *discoverySlotAdvance) Error() string { return workloadfence.ErrStale.Error() }
func (e *discoverySlotAdvance) Unwrap() error { return workloadfence.ErrStale }

// DiscoverySlotAdvance returns the observation for an independent comparison.
// An HTTP status, generic stale error or joined failure is insufficient.
func DiscoverySlotAdvance(err error) *ioriv1.ControllerTarget {
	for ; err != nil; err = errors.Unwrap(err) {
		if advance, ok := err.(*discoverySlotAdvance); ok {
			return proto.CloneOf(advance.seen)
		}
	}
	return nil
}
