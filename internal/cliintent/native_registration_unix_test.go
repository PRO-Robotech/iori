//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestNativeRegistrationJournalRecoversExactStages(t *testing.T) {
	ctx := t.Context()
	actor := Actor{SubjectID: "user:usr_subject", ClientID: "iori-client"}
	pin := NativeRegistrationPin{Origin: "https://kaname.example", ClientID: "kaname-client"}
	target := Target{AccountID: "acc_account", ProjectID: "prj_project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	reservation, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ProjectID: target.ProjectID})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	journal, err := CreateReservation(ctx, path, testOrigin, actor, reservation)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	if err := journal.PinNativeRegistration(pin); err != nil {
		t.Fatal(err)
	}
	appVersion := time.Date(2026, 12, 15, 12, 4, 5, 120040000, time.UTC)
	if err := journal.SaveNativeRegistrationVersion(NativeApplication, appVersion); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("saved an application stage without a reservation: %v", err)
	}
	if err := journal.SaveReceipt(Receipt{OperationID: testOperation, ReservationTarget: target}); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveNativeRegistrationVersion(NativeEnvironment, appVersion); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("saved an environment stage before application confirmation: %v", err)
	}
	if err := journal.SaveNativeRegistrationVersion(NativeApplication, appVersion); err != nil {
		t.Fatal(err)
	}
	first := journal.Record()
	appKey, err := first.NativeRegistrationKey(NativeApplication)
	if err != nil || appKey == first.IdempotencyKey {
		t.Fatalf("invalid application confirmation key: %v", err)
	}
	first.NativeRegistration.Application.Version = ""
	if journal.Record().NativeRegistration.Application.Version == "" {
		t.Fatal("record snapshot can mutate the active journal")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if err := resumed.Record().CheckIdentity(testOrigin, actor); err != nil {
		t.Fatal(err)
	}
	if got, err := resumed.Record().NativeRegistrationKey(NativeApplication); err != nil || got != appKey {
		t.Fatalf("confirmation key changed on resume: %v", err)
	}
	if got := resumed.Record().NativeRegistration.Application.Version; got != "2026-12-15T12:04:05.12004Z" {
		t.Fatalf("changed version on resume: %s", got)
	}
	if err := resumed.PinNativeRegistration(NativeRegistrationPin{Origin: pin.Origin, ClientID: "other-client"}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("accepted a replacement Kaname client: %v", err)
	}
	if err := resumed.SaveNativeRegistrationVersion(NativeApplication, appVersion.Add(time.Microsecond)); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("accepted a replacement version: %v", err)
	}
	const appOp = "ior0123456789abcdefh"
	if err := resumed.SaveNativeRegistrationConfirmation(NativeApplication, appOp, testRequestID); err != nil {
		t.Fatal(err)
	}
	if err := resumed.SaveNativeRegistrationVersion(NativeEnvironment, appVersion.Add(time.Microsecond)); err != nil {
		t.Fatal(err)
	}
	if key, err := resumed.Record().NativeRegistrationKey(NativeEnvironment); err != nil || key == appKey {
		t.Fatalf("environment and application shared confirmation keys: %v", err)
	}
	if err := resumed.SaveNativeRegistrationConfirmation(NativeEnvironment, appOp, ""); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("allowed reuse of the application confirmation outside its stage: %v", err)
	}
}

func TestNativeEnvironmentJournalAcceptsLegacyReservation(t *testing.T) {
	ctx := t.Context()
	actor := Actor{SubjectID: "user:usr_subject", ClientID: "iori-client"}
	target := Target{AccountID: "acc_account", ProjectID: "prj_project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	reservation, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ApplicationID: target.ApplicationID})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	journal, err := CreateReservation(ctx, path, testOrigin, actor, reservation)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	if err := journal.SaveReceipt(Receipt{OperationID: testOperation, ReservationTarget: target}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if got := resumed.Record().NativeRegistration; got != nil {
		t.Fatal("legacy journal acquired native state")
	}
	if err := resumed.PinNativeRegistration(NativeRegistrationPin{Origin: "https://kaname.example", ClientID: "kaname-cli"}); err != nil {
		t.Fatal(err)
	}
	version := time.Date(2026, 12, 15, 12, 4, 5, 120040000, time.UTC)
	if err := resumed.SaveNativeRegistrationVersion(NativeApplication, version); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("allowed application state for an environment-only registration: %v", err)
	}
	if err := resumed.SaveNativeRegistrationVersion(NativeEnvironment, version); err != nil {
		t.Fatal(err)
	}
}
