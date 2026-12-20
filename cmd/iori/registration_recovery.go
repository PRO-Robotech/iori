// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type registrationAccountKey struct{}

func registrationAccountMatches(ctx context.Context, active string) bool {
	expected, _ := ctx.Value(registrationAccountKey{}).(string)
	// The normal interactive profile may issue a token without an active
	// Account. Iori then uses the canonical Account of the reservation.
	return expected == "" || active == "" || expected == active
}

type registrationRecoveryProfile struct {
	api, portal, audience, primaryClient           string
	kaname, registrationPortal, registrationClient string
}

func newRegistrationRecoveryProfile(primary, registration profile) *registrationRecoveryProfile {
	api, portal, err := profileOrigins(primary.APIURL, primary.PortalURL)
	if err != nil {
		return nil
	}
	return &registrationRecoveryProfile{
		api: api, portal: portal, audience: primary.Audience, primaryClient: primary.PortalClientID,
		kaname: registration.Audience, registrationPortal: registration.PortalURL, registrationClient: registration.PortalClientID,
	}
}

func (d *nativeRegistrationDriver) registrationPin(application bool) cliintent.NativeRegistrationPin {
	pin := d.pin
	if application && d.workloadIdentity != nil {
		pin.WorkloadTrustDigest = d.workloadIdentity.trustDigest
		pin.WorkloadClusterID = d.workloadIdentity.clusterID
	}
	return pin
}

func (d *nativeRegistrationDriver) registrationRecoveryPin(application bool) registrationrecovery.Profile {
	p := d.recoveryProfile
	pin := d.registrationPin(application)
	return registrationrecovery.Profile{
		APIOrigin: p.api, PrimaryPortalOrigin: p.portal, PrimaryAudience: p.audience, PrimaryClientID: p.primaryClient,
		RegistrationAudience: p.kaname, RegistrationPortalOrigin: p.registrationPortal, RegistrationClientID: p.registrationClient,
		ClusterID: pin.WorkloadClusterID, WorkloadTrustDigest: pin.WorkloadTrustDigest,
	}
}

func (d *nativeRegistrationDriver) recoveryDigest(application bool) string {
	return d.registrationRecoveryPin(application).Digest()
}

func resumeRegistrationOperation(ctx context.Context, session profileSession, id string, stderr io.Writer) (mutationResult, error) {
	driver := session.nativeRegistration
	if driver == nil || driver.recoveryProfile == nil || driver.registerChild == nil || driver.registrationCredentials == nil {
		return mutationResult{}, fmt.Errorf("%w: use the original Iori and Kaname browser login profile", cliintent.ErrIdentityMismatch)
	}
	if driver.unavailable != nil {
		return mutationResult{}, driver.unavailable
	}
	if session.actor.ClientID != driver.recoveryProfile.primaryClient || session.client.Origin() != driver.recoveryProfile.api {
		return mutationResult{}, fmt.Errorf("%w: sign in with the original Iori and registration OAuth clients", cliintent.ErrIdentityMismatch)
	}
	op, meta, err := session.client.GetOperation(ctx, id)
	if err != nil {
		return mutationResult{meta: meta}, err
	}
	application := op.GetResponse().MessageIs(&ioriv1.ApplicationReservationReceipt{})
	if application && driver.workloadIdentityErr != nil {
		return mutationResult{}, driver.workloadIdentityErr
	}
	profile := driver.recoveryDigest(application)
	write, address, err := ioriclient.PrepareReservationRecovery(op, session.actor.SubjectID, profile)
	if err != nil {
		return mutationResult{meta: meta}, err
	}
	// The reservation supplies the canonical Account. Both credential
	// providers recheck it before continuation and on subsequent requests.
	ctx = context.WithValue(ctx, registrationAccountKey{}, address.GetAccountId())
	credential, err := driver.registrationCredentials(ctx)
	if err != nil || credential.SubjectID != session.actor.SubjectID || credential.ClientID != driver.pin.ClientID {
		return mutationResult{meta: meta}, fmt.Errorf("%w: sign in with the original Iori and registration OAuth clients", cliintent.ErrIdentityMismatch)
	}
	state, stateMeta, err := session.client.RecoverRegistration(ctx, id, session.actor.SubjectID, profile, address, application, nil)
	if err != nil {
		return mutationResult{meta: stateMeta}, err
	}
	path := ""
	if workspace := adminTunnelWorkspace(ctx); workspace != "" {
		path = filepath.Join(workspace, "intent-"+rand.Text()+".intent.json")
	}
	receipt := cliintent.Receipt{OperationID: id, RequestID: meta.RequestID, ReservationTarget: cliintent.TargetFrom(address)}
	journal, err := cliintent.CreateRecoveredReservation(ctx, path, session.client.Origin(), session.actor, write,
		receipt, driver.registrationPin(application), state)
	if err != nil {
		return mutationResult{meta: stateMeta}, err
	}
	defer journal.Close()
	fmt.Fprintln(stderr, "Iori intent file", journal.Path())
	return completeReservation(ctx, session, journal, mutationResult{operation: op, meta: meta}, nil, stderr)
}

func readRecoveredEnvironment(ctx context.Context, session profileSession, record cliintent.Record) (mutationResult, error) {
	write, err := ioriclient.PrepareNativeRegistration(record.Receipt.ReservationTarget.Address(), false)
	if err != nil {
		return mutationResult{}, err
	}
	op, meta, err := session.client.GetOperation(ctx, record.NativeRegistration.Environment.OperationID)
	if err != nil {
		return mutationResult{meta: meta}, err
	}
	if _, err := write.DecodeReceipt(op, session.actor.SubjectID); err != nil {
		return mutationResult{meta: meta}, err
	}
	return mutationResult{operation: op, meta: meta}, nil
}

func registrationWorkloadClaim(ctx context.Context, session profileSession, record cliintent.Record) (bool, ioriclient.ResponseMeta, error) {
	// A known issuance requires at most an idempotent enrollment. This path
	// cannot submit a new service account or key.
	if record.NativeRegistration.WorkloadIdentity.ExpiresAt != "" {
		return false, ioriclient.ResponseMeta{}, nil
	}
	address := record.Receipt.ReservationTarget.Address()
	workload := session.nativeRegistration.workloadIdentity
	claim := &ioriclient.RegistrationWorkloadClaim{
		Key: record.IdempotencyKey, Audience: workload.trust.VaultAudience,
		Profile:     session.nativeRegistration.registrationRecoveryPin(true),
		Credentials: session.nativeRegistration.registrationCredentials,
	}
	state, meta, err := session.client.RecoverRegistration(ctx, record.Receipt.OperationID, session.actor.SubjectID,
		record.Reservation.RecoveryProfile, address, true, claim)
	if err != nil {
		return false, meta, err
	}
	native := record.NativeRegistration
	if registrationversion.Format(state.GetApplication().GetKanameSourceVersion().AsTime()) != native.Application.Version ||
		registrationversion.Format(state.GetEnvironment().GetKanameSourceVersion().AsTime()) != native.Environment.Version {
		return false, meta, cliintent.ErrInvalidReceipt
	}
	if state.GetWorkloadClaimed() {
		return false, meta, nil
	}
	if err := verifyRecoveredWorkloadEnrollment(ctx, session, address); err != nil {
		return false, meta, fmt.Errorf("Iori could not verify workload enrollment from the previous attempt: %w", err)
	}
	return true, meta, nil
}

func verifyRecoveredWorkloadEnrollment(ctx context.Context, session profileSession, address *ioriv1.EnvironmentAddress) error {
	app := &ioriv1.ApplicationAddress{
		AccountId: address.GetAccountId(), ProjectId: address.GetProjectId(), ApplicationId: address.GetApplicationId(),
	}
	subject := session.actor.SubjectID
	driver := session.nativeRegistration
	if driver.verifyWorkloadIdentity == nil || driver.workloadIdentity == nil {
		return cliintent.ErrInvalidRecord
	}
	enrollment, err := session.client.ReadCurrentWorkloadEnrollment(ctx, app, subject)
	if err != nil {
		return err
	}
	workload := driver.workloadIdentity
	if enrollment.GetClusterId() != workload.clusterID || enrollment.GetAudience() != workload.trust.VaultAudience {
		return errors.New("Iori workload enrollment does not match this installation")
	}
	accountOperation := enrollment.GetServiceAccountOperationId()
	expected := ioriclient.NativeWorkloadEnrollment{
		AccountID: app.GetAccountId(), ApplicationID: app.GetApplicationId(), SubjectID: subject,
		ServiceAccountID: enrollment.GetServiceAccountId(), ServiceAccountOperationID: accountOperation,
		ClientID: enrollment.GetClientId(), OperationID: enrollment.GetKanameOperationId(),
		Audience: enrollment.GetAudience(), ExpiresAt: enrollment.GetExpiresAt().AsTime(),
	}
	if err := driver.verifyWorkloadIdentity(ctx, expected, accountOperation); err != nil {
		return err
	}
	current, err := session.client.ReadWorkloadEnrollment(ctx, app, enrollment.GetOperationId(), subject)
	if err != nil {
		return err
	}
	if !proto.Equal(enrollment, current) {
		return errors.New("Iori workload enrollment changed during recovery")
	}
	return nil
}
