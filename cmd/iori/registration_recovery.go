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
	"time"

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
	return d.recoveryProfile.bind(d.registrationPin(application))
}

func (p *registrationRecoveryProfile) bind(pin cliintent.NativeRegistrationPin) registrationrecovery.Profile {
	return registrationrecovery.Profile{
		APIOrigin: p.api, PrimaryPortalOrigin: p.portal, PrimaryAudience: p.audience, PrimaryClientID: p.primaryClient,
		RegistrationAudience: p.kaname, RegistrationPortalOrigin: p.registrationPortal, RegistrationClientID: p.registrationClient,
		ClusterID: pin.WorkloadClusterID, WorkloadTrustDigest: pin.WorkloadTrustDigest,
	}
}

// The grant command has a catalog session, not a reservation journal. Derive
// the expected fingerprint from the local login profile, never from the ID
// or the server receipt. Environment reservations do not enroll a new identity.
func (p profile) grantRecoveryDigest(application bool) (string, error) {
	registered, err := p.registrationLoginProfile()
	if err != nil {
		return "", err
	}
	recovery := newRegistrationRecoveryProfile(p, registered)
	if recovery == nil {
		return "", cliintent.ErrIdentityMismatch
	}
	var pin cliintent.NativeRegistrationPin
	if application {
		trust, err := loadWorkloadIdentityTrust(p)
		if err != nil {
			return "", err
		}
		if trust != nil {
			pin.WorkloadClusterID, pin.WorkloadTrustDigest = trust.clusterID, trust.trustDigest
		}
	}
	return recovery.bind(pin).Digest(), nil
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

// Each external create needs its own grant. Another session can continue
// only from an independently verified Kaname receipt.
func registrationWorkloadClaim(ctx context.Context, session profileSession, journal *cliintent.Journal) (bool, ioriclient.ResponseMeta, error) {
	record := journal.Record()
	progress := record.NativeRegistration.WorkloadIdentity
	if progress.ExpiresAt != "" {
		return false, ioriclient.ResponseMeta{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	address := record.Receipt.ReservationTarget
	workload := session.nativeRegistration.workloadIdentity
	account, meta, err := readWorkloadStep(ctx, session, record, "")
	if err != nil {
		return false, meta, err
	}
	if !account.GetWorkloadClaimed() {
		err = verifyRecoveredWorkloadEnrollment(ctx, session, address.Address())
		if err == nil {
			return true, meta, nil
		}
		var status *ioriclient.APIError
		if account.WorkloadClaimed == nil || !errors.As(err, &status) || status.HTTPStatus != 404 || status.Reason != "TARGET_NOT_FOUND" {
			return false, meta, fmt.Errorf("Iori could not verify workload enrollment from the previous attempt: %w", err)
		}
	} else if !progress.AccountStarted || progress.AccountOperationID != "" {
		meta, err = workload.registerAccount(ctx, journal, address, session.actor.SubjectID, &progress)
		if err != nil {
			return false, meta, err
		}
	}
	federation, meta, err := readWorkloadStep(ctx, session, journal.Record(), registrationrecovery.Federation)
	if err != nil {
		return false, meta, err
	}
	proof := federation.GetWorkloadObservation()
	progress.AccountStarted, progress.AccountConfirmed = true, true
	progress.AccountOperationID = proof.GetServiceAccountOperationId()
	progress.ServiceAccountID = proof.GetServiceAccountId()
	if err := journal.SaveWorkloadIdentity(progress); err != nil {
		return false, meta, err
	}
	if federation.GetWorkloadClaimed() && (progress.KeyIntentDigest == "" || progress.KeyOperationID != "") {
		return false, meta, nil
	}
	// Obtain a complete receipt before resuming a key without a local grant.
	// The regular register path will then skip both external writes.
	observed, meta, err := readWorkloadStep(ctx, session, record, registrationrecovery.Issuance)
	if err != nil {
		return false, meta, err
	}
	return finishObservedWorkload(ctx, session, journal, observed.GetWorkloadObservation())
}

func readWorkloadStep(ctx context.Context, session profileSession, record cliintent.Record, step string) (*ioriv1.RegistrationRecovery, ioriclient.ResponseMeta, error) {
	address := record.Receipt.ReservationTarget.Address()
	workload := session.nativeRegistration.workloadIdentity
	claim := &ioriclient.RegistrationWorkloadClaim{
		Step: step, Key: record.IdempotencyKey, Audience: workload.trust.VaultAudience,
		Profile:     session.nativeRegistration.registrationRecoveryPin(true),
		Credentials: session.nativeRegistration.registrationCredentials,
	}
	progress := record.NativeRegistration.WorkloadIdentity
	if step == registrationrecovery.Federation && progress.AccountConfirmed {
		claim.KnownAccount = &ioriclient.WorkloadServiceAccountTicket{OperationID: progress.AccountOperationID, ServiceAccountID: progress.ServiceAccountID}
	}
	state, meta, err := session.client.RecoverRegistration(ctx, record.Receipt.OperationID, session.actor.SubjectID,
		record.Reservation.RecoveryProfile, address, true, claim)
	if err != nil {
		return nil, meta, err
	}
	native := record.NativeRegistration
	if registrationversion.Format(state.GetApplication().GetKanameSourceVersion().AsTime()) != native.Application.Version ||
		registrationversion.Format(state.GetEnvironment().GetKanameSourceVersion().AsTime()) != native.Environment.Version {
		return nil, meta, cliintent.ErrInvalidReceipt
	}
	return state, meta, nil
}

func finishObservedWorkload(ctx context.Context, session profileSession, journal *cliintent.Journal, proof *ioriv1.RegistrationWorkloadObservation) (bool, ioriclient.ResponseMeta, error) {
	record := journal.Record()
	progress := record.NativeRegistration.WorkloadIdentity
	if !registrationrecovery.ValidObservation(registrationrecovery.Issuance, proof, false) ||
		proof.GetServiceAccountId() != progress.ServiceAccountID || proof.GetServiceAccountOperationId() != progress.AccountOperationID {
		return false, ioriclient.ResponseMeta{}, cliintent.ErrInvalidReceipt
	}
	workload := session.nativeRegistration.workloadIdentity
	input := workload.federationInput(record, progress)
	digest, err := ioriclient.PrepareWorkloadFederation(input)
	if err != nil {
		return false, ioriclient.ResponseMeta{}, err
	}
	if progress.KeyIntentDigest != "" && progress.KeyIntentDigest != digest {
		return false, ioriclient.ResponseMeta{}, cliintent.ErrBodyMismatch
	}
	ticket := ioriclient.WorkloadFederationTicket{Origin: record.NativeRegistration.Pin.Origin, SubjectID: session.actor.SubjectID,
		OperationID: proof.GetKanameOperationId(), ClientID: proof.GetClientId(), IntentDigest: digest}
	receipt, meta, err := workload.client.PollWorkloadFederation(ctx, input, ticket, session.actor.SubjectID)
	if err != nil {
		return false, meta, err
	}
	if receipt == nil || receipt.ClientID != ticket.ClientID || receipt.OperationID != ticket.OperationID || receipt.IntentDigest != ticket.IntentDigest ||
		receipt.ServiceAccountID != progress.ServiceAccountID || receipt.AccountID != input.AccountID || receipt.ApplicationID != input.ApplicationID ||
		receipt.VaultAudience != input.VaultAudience || !receipt.ExpiresAt.After(time.Now()) {
		return false, meta, cliintent.ErrInvalidReceipt
	}
	progress.KeyOperationID, progress.ClientID, progress.KeyIntentDigest = ticket.OperationID, ticket.ClientID, digest
	progress.ExpiresAt = receipt.ExpiresAt.UTC().Format(time.RFC3339Nano)
	return false, meta, journal.SaveWorkloadIdentity(progress)
}

func verifyRecoveredWorkloadEnrollment(ctx context.Context, session profileSession, address *ioriv1.EnvironmentAddress) error {
	_, err := readVerifiedWorkloadEnrollment(ctx, session, address)
	return err
}

func readVerifiedWorkloadEnrollment(ctx context.Context, session profileSession, address *ioriv1.EnvironmentAddress) (*ioriv1.WorkloadEnrollment, error) {
	app := &ioriv1.ApplicationAddress{
		AccountId: address.GetAccountId(), ProjectId: address.GetProjectId(), ApplicationId: address.GetApplicationId(),
	}
	subject := session.actor.SubjectID
	driver := session.nativeRegistration
	if driver == nil || driver.verifyWorkloadIdentity == nil || driver.workloadIdentity == nil {
		return nil, cliintent.ErrInvalidRecord
	}
	enrollment, err := session.client.ReadCurrentWorkloadEnrollment(ctx, app, subject)
	if err != nil {
		return nil, err
	}
	workload := driver.workloadIdentity
	if enrollment.GetClusterId() != workload.clusterID || enrollment.GetAudience() != workload.trust.VaultAudience {
		return nil, errors.New("Iori workload enrollment does not match this installation")
	}
	accountOperation := enrollment.GetServiceAccountOperationId()
	expected := ioriclient.NativeWorkloadEnrollment{
		AccountID: app.GetAccountId(), ApplicationID: app.GetApplicationId(), SubjectID: subject,
		ServiceAccountID: enrollment.GetServiceAccountId(), ServiceAccountOperationID: accountOperation,
		ClientID: enrollment.GetClientId(), OperationID: enrollment.GetKanameOperationId(),
		Audience: enrollment.GetAudience(), ExpiresAt: enrollment.GetExpiresAt().AsTime(),
	}
	if err := driver.verifyWorkloadIdentity(ctx, expected, accountOperation); err != nil {
		return nil, err
	}
	current, err := session.client.ReadWorkloadEnrollment(ctx, app, enrollment.GetOperationId(), subject)
	if err != nil {
		return nil, err
	}
	if !proto.Equal(enrollment, current) {
		return nil, errors.New("Iori workload enrollment changed during recovery")
	}
	return enrollment, nil
}
