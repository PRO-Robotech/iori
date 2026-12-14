// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	ReserveApplication Kind = "reserve-application"
	ReserveEnvironment Kind = "reserve-environment"
)

// CreateReservation records the original request and identity before sending it.
func CreateReservation(ctx context.Context, path, origin string, actor Actor, write ioriclient.ReservationWrite) (*Journal, error) {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil {
		return nil, ErrInvalidRecord
	}
	key, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrStorage
	}
	input := write.Input()
	intent := Intent{
		Version: formatVersion, EncodingVersion: EncodingVersion, Kind: reservationKind(input),
		Origin: canonicalOrigin, Actor: actor, Method: http.MethodPost, Path: write.Path(),
		IdempotencyKey: key.String(), BodySHA256: fingerprint(write.Body()), Reservation: &input,
	}
	return Create(ctx, path, intent)
}

func reservationKind(input ioriclient.ReservationInput) Kind {
	if input.ProjectID != "" {
		return ReserveApplication
	}
	return ReserveEnvironment
}

func (i Intent) validReservation() bool {
	if i.Reservation == nil || i.Vault != nil || i.BodyHMAC != "" || i.WritePrecondition != "" ||
		i.Target != (Target{}) || i.Source != (Source{}) || i.Method != http.MethodPost ||
		reservationKind(*i.Reservation) != i.Kind {
		return false
	}
	_, err := i.ReservationRequest()
	return err == nil
}

// ReservationRequest reconstructs the exact original HTTPS request.
func (i Intent) ReservationRequest() (ioriclient.ReservationWrite, error) {
	if i.Reservation == nil {
		return ioriclient.ReservationWrite{}, ErrInvalidRecord
	}
	write, err := ioriclient.PrepareReservation(*i.Reservation)
	if err != nil {
		return ioriclient.ReservationWrite{}, ErrInvalidRecord
	}
	if write.Path() != i.Path || fingerprint(write.Body()) != i.BodySHA256 {
		return ioriclient.ReservationWrite{}, ErrBodyMismatch
	}
	return write, nil
}

func (i Intent) matchesReservation(address Target) bool {
	return i.Reservation != nil && address.valid() &&
		(i.Reservation.ProjectID == "" || address.ProjectID == i.Reservation.ProjectID) &&
		(i.Reservation.ApplicationID == "" || address.ApplicationID == i.Reservation.ApplicationID)
}
