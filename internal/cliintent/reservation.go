// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	ReserveApplication Kind = "reserve-application"
	ReserveEnvironment Kind = "reserve-environment"
)

// CreateReservation records the original request and identity before sending it.
func CreateReservation(ctx context.Context, path, origin string, actor Actor, write ioriclient.ReservationWrite) (*Journal, error) {
	intent, err := reservationIntent(origin, actor, write)
	if err != nil {
		return nil, err
	}
	return Create(ctx, path, intent)
}

// CreateRecoveredReservation publishes only a journal that already contains
// the exact read-back receipt. It cannot resume by creating a reservation.
func CreateRecoveredReservation(ctx context.Context, path, origin string, actor Actor, write ioriclient.ReservationWrite,
	receipt Receipt, pin NativeRegistrationPin, state *ioriv1.RegistrationRecovery,
) (*Journal, error) {
	intent, err := reservationIntent(origin, actor, write)
	if err != nil {
		return nil, err
	}
	if state == nil || state.GetWorkloadClaimed() || receipt.ReservationTarget != TargetFrom(state.GetAddress()) {
		return nil, ErrInvalidReceipt
	}
	native := &NativeRegistration{Pin: pin}
	native.Application = recoveredNativeProgress(state.GetApplication())
	native.Environment = recoveredNativeProgress(state.GetEnvironment())
	return createRecord(ctx, path, Record{Intent: intent, Receipt: &receipt, NativeRegistration: native, Recovered: true}, [vaultKeySize]byte{})
}

func recoveredNativeProgress(stage *ioriv1.RegistrationRecoveryStage) NativeProgress {
	if stage == nil {
		return NativeProgress{}
	}
	return NativeProgress{OperationID: stage.GetOperationId(), Version: registrationversion.Format(stage.GetKanameSourceVersion().AsTime())}
}

func reservationIntent(origin string, actor Actor, write ioriclient.ReservationWrite) (Intent, error) {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil {
		return Intent{}, ErrInvalidRecord
	}
	key, err := uuid.NewRandom()
	if err != nil {
		return Intent{}, ErrStorage
	}
	input := write.Input()
	return Intent{
		Version: formatVersion, EncodingVersion: EncodingVersion, Kind: reservationKind(input),
		Origin: canonicalOrigin, Actor: actor, Method: http.MethodPost, Path: write.Path(),
		IdempotencyKey: key.String(), BodySHA256: fingerprint(write.Body()), Reservation: &input,
	}, nil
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

// NativeMutationSeed is stable across sessions for a reservation with an
// authenticated recovery profile. Older reservations keep their original key.
func (r Record) nativeMutationSeed() string {
	if r.Reservation != nil && r.Reservation.RecoveryProfile != "" && r.Receipt != nil {
		return r.Receipt.OperationID
	}
	return r.IdempotencyKey
}

func (i Intent) matchesReservation(address Target) bool {
	return i.Reservation != nil && address.valid() &&
		(i.Reservation.ProjectID == "" || address.ProjectID == i.Reservation.ProjectID) &&
		(i.Reservation.ApplicationID == "" || address.ApplicationID == i.Reservation.ApplicationID)
}
