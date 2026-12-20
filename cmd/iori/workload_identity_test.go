//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestWorkloadIdentityResumesKnownOperations(t *testing.T) {
	ctx := t.Context()
	journal, actor, fixture, driver := readyIdentityEnrollment(t)
	path := journal.Path()
	fixture.failFirstKeyPoll = true
	if _, err := driver.register(ctx, journal, actor.SubjectID); err == nil {
		t.Fatal("expected interruption while reading the key operation")
	}
	record := journal.Record()
	progress := record.NativeRegistration.WorkloadIdentity
	if !progress.AccountConfirmed || progress.KeyOperationID != fixture.keyOperation ||
		progress.ClientID != fixture.clientID || progress.KeyIntentDigest == "" || progress.ExpiresAt != "" {
		t.Fatalf("wrong recovery coordinates after interruption: %+v", progress)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := cliintent.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if _, err := driver.register(ctx, journal, actor.SubjectID); err != nil {
		t.Fatal(err)
	}
	if _, err := driver.register(ctx, journal, actor.SubjectID); err != nil {
		t.Fatal(err)
	}
	if fixture.accounts != 1 || fixture.keys != 1 || fixture.keyPolls != 2 ||
		journal.Record().NativeRegistration.WorkloadIdentity.ExpiresAt != fixture.expiresAt.Format(time.RFC3339Nano) {
		t.Fatalf("resume created a second Kaname resource: accounts %d keys %d polls %d",
			fixture.accounts, fixture.keys, fixture.keyPolls)
	}
}

func TestWorkloadIdentityStopsAfterUnknownSubmission(t *testing.T) {
	journal, actor, fixture, driver := readyIdentityEnrollment(t)
	fixture.loseKeySubmission = true
	for i := 0; i < 2; i++ {
		if _, err := driver.register(t.Context(), journal, actor.SubjectID); !errors.Is(err, ioriclient.ErrAmbiguous) {
			t.Fatalf("unconfirmed key submission returned %v", err)
		}
	}
	if fixture.keys != 1 || fixture.keyPolls != 0 {
		t.Fatal("resume sent another key POST after an unknown outcome")
	}
	driver.trustDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := driver.register(t.Context(), journal, actor.SubjectID); !errors.Is(err, cliintent.ErrIdentityMismatch) {
		t.Fatalf("resuming with changed trust returned %v", err)
	}
}

func TestWorkloadIdentityResumesAfterKanameDeniesSubmission(t *testing.T) {
	journal, actor, fixture, driver := readyIdentityEnrollment(t)
	fixture.denyKeySubmission = true
	if _, err := driver.register(t.Context(), journal, actor.SubjectID); !errors.Is(err, ioriclient.ErrNativeKanameRequestDenied) {
		t.Fatalf("unexpected denial: %v", err)
	}
	progress := journal.Record().NativeRegistration.WorkloadIdentity
	if !progress.AccountConfirmed || progress.KeyIntentDigest != "" || progress.KeyOperationID != "" {
		t.Fatalf("denial changed the completed account or left a key submission in doubt: %+v", progress)
	}
	fixture.denyKeySubmission = false
	if _, err := driver.register(t.Context(), journal, actor.SubjectID); err != nil {
		t.Fatal(err)
	}
	if fixture.accounts != 1 || fixture.keys != 2 || fixture.keyPolls != 1 {
		t.Fatal("resuming after a denial changed the confirmed service account")
	}
}

type workloadIdentityFixture struct {
	t                                                      *testing.T
	account, app, subject                                  string
	sva, clientID                                          string
	saOperation, keyOperation                              string
	expiresAt                                              time.Time
	accounts, keys, keyPolls                               int
	failFirstKeyPoll, loseKeySubmission, denyKeySubmission bool
}

func (f *workloadIdentityFixture) SubmitWorkloadServiceAccount(_ context.Context, account, app, subject, reservation string,
	before func() error,
) (ioriclient.WorkloadServiceAccountTicket, ioriclient.ResponseMeta, error) {
	if account != f.account || app != f.app || subject != f.subject || reservation == "" {
		f.t.Fatal("service account request changed user or scope")
	}
	if err := before(); err != nil {
		return ioriclient.WorkloadServiceAccountTicket{}, ioriclient.ResponseMeta{}, err
	}
	f.accounts++
	return ioriclient.WorkloadServiceAccountTicket{OperationID: f.saOperation, ServiceAccountID: f.sva}, ioriclient.ResponseMeta{}, nil
}

func (f *workloadIdentityFixture) PollWorkloadServiceAccount(_ context.Context, account, app, subject string,
	ticket ioriclient.WorkloadServiceAccountTicket,
) (bool, ioriclient.ResponseMeta, error) {
	if account != f.account || app != f.app || subject != f.subject || ticket.OperationID != f.saOperation || ticket.ServiceAccountID != f.sva {
		f.t.Fatal("poll did not read the original service account operation")
	}
	return true, ioriclient.ResponseMeta{}, nil
}

func (f *workloadIdentityFixture) SubmitWorkloadFederation(_ context.Context, input ioriclient.WorkloadFederationInput, subject string,
	before func() error,
) (ioriclient.WorkloadFederationTicket, ioriclient.ResponseMeta, error) {
	if input.ServiceAccountOperationID != f.saOperation || input.ReservationOperationID == "" || input.AccountID != f.account ||
		input.ApplicationID != f.app || input.ServiceAccountID != f.sva ||
		input.VaultAudience != "urn:iori:test:workload" || input.Issuer != "https://cluster.example" || subject != f.subject {
		f.t.Fatal("key issuance changed workload scope or registration actor")
	}
	if err := before(); err != nil {
		return ioriclient.WorkloadFederationTicket{}, ioriclient.ResponseMeta{}, err
	}
	f.keys++
	if f.denyKeySubmission {
		return ioriclient.WorkloadFederationTicket{}, ioriclient.ResponseMeta{}, ioriclient.ErrNativeKanameRequestDenied
	}
	if f.loseKeySubmission {
		return ioriclient.WorkloadFederationTicket{}, ioriclient.ResponseMeta{}, ioriclient.ErrAmbiguous
	}
	return ioriclient.WorkloadFederationTicket{OperationID: f.keyOperation, ClientID: f.clientID}, ioriclient.ResponseMeta{}, nil
}

func (f *workloadIdentityFixture) PollWorkloadFederation(_ context.Context, input ioriclient.WorkloadFederationInput,
	ticket ioriclient.WorkloadFederationTicket, subject string,
) (*ioriclient.WorkloadFederationReceipt, ioriclient.ResponseMeta, error) {
	f.keyPolls++
	digest, err := ioriclient.PrepareWorkloadFederation(input)
	if err != nil || ticket.OperationID != f.keyOperation || ticket.ClientID != f.clientID || ticket.IntentDigest != digest ||
		ticket.Origin != "https://kaname.example" || ticket.SubjectID != f.subject || subject != f.subject {
		f.t.Fatal("key poll did not use the saved digest and operation under the original user")
	}
	if f.failFirstKeyPoll && f.keyPolls == 1 {
		return nil, ioriclient.ResponseMeta{}, errors.New("temporary Kaname read failure")
	}
	return &ioriclient.WorkloadFederationReceipt{OperationID: ticket.OperationID, AccountID: f.account, ApplicationID: f.app, ServiceAccountID: f.sva,
		ClientID: ticket.ClientID, VaultAudience: input.VaultAudience, IntentDigest: digest, ExpiresAt: f.expiresAt}, ioriclient.ResponseMeta{}, nil
}

func readyIdentityEnrollment(t *testing.T) (*cliintent.Journal, cliintent.Actor, *workloadIdentityFixture, *workloadIdentityRegistration) {
	t.Helper()
	return readyIdentityEnrollmentAt(t, "https://kaname.example")
}

func readyIdentityEnrollmentAt(t *testing.T, origin string) (*cliintent.Journal, cliintent.Actor, *workloadIdentityFixture, *workloadIdentityRegistration) {
	t.Helper()
	return readyIdentityWithProfile(t, origin, nil)
}

func readyIdentityWithProfile(t *testing.T, origin string, recovery *registrationRecoveryProfile) (*cliintent.Journal, cliintent.Actor, *workloadIdentityFixture, *workloadIdentityRegistration) {
	t.Helper()
	const app = "iap-00000000000000001"
	const env = "ien-00000000000000001"
	dir := protectedFixtureDir(t)
	actor := cliintent.Actor{SubjectID: "user:" + ids.NewID("usr"), ClientID: "iori-cli"}
	account, project := ids.NewID("acc"), ids.NewID("prj")
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "issuer.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture := &workloadIdentityFixture{t: t, account: account, app: app, subject: actor.SubjectID,
		sva: ids.NewID("sva"), clientID: ids.NewID("soc"), saOperation: ids.NewID("iop"), keyOperation: ids.NewID("iop"),
		expiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Second)}
	driver, err := newWorkloadIdentityRegistration(profile{Registration: &registrationProfile{WorkloadFederation: &workloadFederationProfile{
		ClusterID: "site", OIDCIssuer: "https://cluster.example", PublicKeyFile: key,
		VaultAudience: "urn:iori:test:workload", TTLSeconds: 3600,
	}}}, fixture)
	if err != nil {
		t.Fatal(err)
	}
	pin := cliintent.NativeRegistrationPin{Origin: origin, ClientID: "registration-cli"}
	registration := nativeRegistrationDriver{pin: pin, workloadIdentity: driver,
		registerChild: func(context.Context, ioriclient.NativeRegistrationWrite, string) (time.Time, ioriclient.ResponseMeta, error) {
			t.Fatal("reserving trust should not call Kaname")
			return time.Time{}, ioriclient.ResponseMeta{}, nil
		}}
	apiOrigin := "https://iori.example"
	input := ioriclient.ReservationInput{ProjectID: project}
	if recovery != nil {
		registration.recoveryProfile = recovery
		input.RecoveryProfile = registration.recoveryDigest(true)
		apiOrigin = recovery.api
	}
	write, err := ioriclient.PrepareReservation(input)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := cliintent.CreateReservation(t.Context(), filepath.Join(dir, "intent.json"), apiOrigin, actor, write)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	if err := bindNativeRegistration(&registration, journal); err != nil {
		t.Fatal(err)
	}
	withoutWorkload := registration
	withoutWorkload.workloadIdentity = nil
	if err := bindNativeRegistration(&withoutWorkload, journal); !errors.Is(err, cliintent.ErrIdentityMismatch) {
		t.Fatalf("resume changed the workload profile before receiving the reservation: %v", err)
	}
	if err := journal.SaveReceipt(cliintent.Receipt{OperationID: ids.NewID("ior"), ReservationTarget: cliintent.Target{
		AccountID: account, ProjectID: project, ApplicationID: app, EnvironmentID: env,
	}}); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []cliintent.NativeStage{cliintent.NativeApplication, cliintent.NativeEnvironment} {
		if err := journal.SaveNativeRegistrationVersion(stage, time.Now().UTC().Truncate(time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		if err := journal.SaveNativeRegistrationConfirmation(stage, ids.NewID("ior"), ""); err != nil {
			t.Fatal(err)
		}
	}
	return journal, actor, fixture, driver
}
