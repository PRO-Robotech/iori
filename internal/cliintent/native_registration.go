// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
)

type NativeStage string

const (
	NativeApplication NativeStage = "application"
	NativeEnvironment NativeStage = "environment"
)

// NativeRegistrationPin identifies the trusted Kaname profile selected at
// reservation time. The original Iori actor remains in the enclosing intent.
type NativeRegistrationPin struct {
	Origin              string `json:"origin"`
	ClientID            string `json:"clientId"`
	WorkloadTrustDigest string `json:"workloadTrustDigest,omitempty"`
	WorkloadClusterID   string `json:"workloadClusterId,omitempty"`
}

// NativeProgress records the Kaname version and the successful Iori operation.
// It holds only recovery coordinates and server-assigned identifiers.
type NativeProgress struct {
	Version     string `json:"version,omitempty"`
	OperationID string `json:"operationId,omitempty"`
	RequestID   string `json:"requestId,omitempty"`
}

type NativeRegistration struct {
	Pin              NativeRegistrationPin    `json:"pin"`
	Application      NativeProgress           `json:"application,omitzero"`
	Environment      NativeProgress           `json:"environment,omitzero"`
	WorkloadIdentity WorkloadIdentityProgress `json:"workloadIdentity,omitzero"`
}

func (p NativeRegistrationPin) valid(i Intent) bool {
	origin, err := ioriclient.NormalizeOrigin(p.Origin)
	subject, human := strings.CutPrefix(i.Actor.SubjectID, "user:")
	workload := (p.WorkloadTrustDigest == "" && p.WorkloadClusterID == "") ||
		(i.Kind == ReserveApplication && sha256Digest.MatchString(p.WorkloadTrustDigest) && jwsv1.ValidID(p.WorkloadClusterID))
	return err == nil && origin == p.Origin && origin != i.Origin &&
		human && kanameID.MatchString(subject) &&
		kanameID.MatchString(p.ClientID) && p.ClientID != i.Actor.ClientID && workload
}

func (p NativeProgress) valid() bool {
	if p.Version == "" {
		return p == (NativeProgress{})
	}
	_, ok := registrationversion.Parse(p.Version)
	if !ok {
		return false
	}
	if p.OperationID == "" {
		return p.RequestID == ""
	}
	return ids.IsValid(p.OperationID, "ior") && validCorrelation(p.RequestID)
}

func (n NativeRegistration) valid(r Record) bool {
	if r.Version != formatVersion || r.Reservation == nil || !n.Pin.valid(r.Intent) ||
		!n.Application.valid() || !n.Environment.valid() || !n.WorkloadIdentity.valid(r, n) {
		return false
	}
	if r.Kind == ReserveEnvironment && n.Application != (NativeProgress{}) {
		return false
	}
	if r.Kind == ReserveApplication && n.Environment != (NativeProgress{}) && n.Application.OperationID == "" {
		return false
	}
	if r.Receipt == nil {
		return n.Application == (NativeProgress{}) && n.Environment == (NativeProgress{})
	}
	return n.Application.OperationID != r.Receipt.OperationID && n.Environment.OperationID != r.Receipt.OperationID &&
		(n.Application.OperationID == "" || n.Application.OperationID != n.Environment.OperationID)
}

func (n *NativeRegistration) progress(stage NativeStage) *NativeProgress {
	switch stage {
	case NativeApplication:
		return &n.Application
	case NativeEnvironment:
		return &n.Environment
	default:
		return nil
	}
}

// NativeRegistrationKey derives distinct stable confirmation keys from the
// immutable reservation key, so a lost reply never leads to a new mutation.
func (r Record) NativeRegistrationKey(stage NativeStage) (string, error) {
	if r.NativeRegistration == nil || r.Receipt == nil {
		return "", ErrInvalidRecord
	}
	progress := r.NativeRegistration.progress(stage)
	if progress == nil || progress.Version == "" {
		return "", ErrInvalidRecord
	}
	digest := sha256.Sum256([]byte("iori-native-confirmation\x00" + string(stage) + "\x00" + r.nativeMutationSeed()))
	return "native-" + hex.EncodeToString(digest[:]), nil
}

// PinNativeRegistration persists the trusted destination before any native
// request. Reopening an intent with another destination cannot rewrite the pin.
func (j *Journal) PinNativeRegistration(pin NativeRegistrationPin) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if prior := j.record.NativeRegistration; prior != nil {
		if prior.Pin != pin {
			return ErrIdentityMismatch
		}
		return nil
	}
	next := j.record
	next.NativeRegistration = &NativeRegistration{Pin: pin}
	if !next.NativeRegistration.valid(next) {
		return ErrInvalidRecord
	}
	return j.save(next)
}

// SaveNativeRegistrationVersion records evidence before attempting confirmation.
func (j *Journal) SaveNativeRegistrationVersion(stage NativeStage, version time.Time) error {
	if !registrationversion.Valid(version) {
		return ErrInvalidReceipt
	}
	return j.updateNativeRegistration(stage, func(progress *NativeProgress) bool {
		exact := registrationversion.Format(version)
		if progress.Version != "" && progress.Version != exact {
			return false
		}
		progress.Version = exact
		return true
	})
}

// SaveNativeRegistrationConfirmation accepts only the same successful operation
// if a subsequent authorized replay brings its receipt back.
func (j *Journal) SaveNativeRegistrationConfirmation(stage NativeStage, operationID, requestID string) error {
	if !ids.IsValid(operationID, "ior") || !validCorrelation(requestID) {
		return ErrInvalidReceipt
	}
	return j.updateNativeRegistration(stage, func(progress *NativeProgress) bool {
		if progress.Version == "" || (progress.OperationID != "" && progress.OperationID != operationID) {
			return false
		}
		progress.OperationID = operationID
		if progress.RequestID == "" {
			progress.RequestID = requestID
		}
		return true
	})
}

func (j *Journal) updateNativeRegistration(stage NativeStage, update func(*NativeProgress) bool) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if j.record.NativeRegistration == nil || j.record.Receipt == nil {
		return ErrInvalidRecord
	}
	native := *j.record.NativeRegistration
	progress := native.progress(stage)
	if progress == nil || !update(progress) {
		return ErrInvalidReceipt
	}
	if native == *j.record.NativeRegistration {
		return nil
	}
	next := j.record
	next.NativeRegistration = &native
	if !native.valid(next) {
		return ErrInvalidReceipt
	}
	return j.save(next)
}
