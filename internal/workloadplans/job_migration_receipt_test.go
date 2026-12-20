// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestApprovedJobMigrationReceiptPostgres(t *testing.T) {
	_, cfg, _ := jobPlanStoreFixture(t)
	wal := &planFixtureAuthority{}
	writer, err := OpenJobPostgresStore(t.Context(), cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	reader, err := OpenJobPostgresStore(t.Context(), cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)

	entry := jobPlanFixture(t, "migration-run")
	job := entry.Selection
	message := []byte("fixture signed migration authorization")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	envelope := struct {
		Approval  string `json:"approval"`
		Signature []byte `json:"signature"`
	}{base64.RawURLEncoding.EncodeToString(message), ed25519.Sign(key, message)}
	selection := workloaddelivery.JobMigrationSelection{DecisionID: uuid.NewString(), ApprovalDigest: planDigest("a")}
	permit, err := workloaddelivery.EncodePrepare(envelope)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := effectreadback.SetProtectedJobMigrationApproval(entry.DeliveryProfile, selection, permit, planDigest("5"), planDigest("4"))
	if err != nil {
		t.Fatal(err)
	}
	entry.DeliveryProfile = profile
	initial, err := writer.PutApprovedJobPlan(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := reader.FindApprovedJobPlan(t.Context(), job)
	assertJobPlan(t, persisted, err, initial)
	delivery, _, err := persisted.DecodeDeliveryProfile()
	if err != nil || delivery.DirectDelivery.JobMigration != selection || !bytes.Equal(delivery.JobMigrationApproval, permit) {
		t.Fatalf("persisted protected profile lost the exact permit: %v", err)
	}
	retry, err := effectreadback.SetProtectedJobMigrationApproval(profile, selection, permit, planDigest("5"), planDigest("4"))
	if err != nil || !bytes.Equal(retry, profile) {
		t.Fatalf("exact permit attachment is not idempotent: %v", err)
	}
	envelope.Signature[0] ^= 1
	altered, err := workloaddelivery.EncodePrepare(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := effectreadback.SetProtectedJobMigrationApproval(profile, selection, altered, planDigest("5"), planDigest("4")); !errors.Is(err, effectreadback.ErrWorkloadPlanConflict) {
		t.Fatalf("signed permit replacement was accepted: %v", err)
	}
}
