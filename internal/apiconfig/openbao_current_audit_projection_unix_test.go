//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestOpenBaoCurrentAuditProjectionRequiresTheExactSignedRead(t *testing.T) {
	report := newKubernetesReportFixture(t)
	report.reportCurrent()
	receipt := report.readback.Receipt
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)

	key := dborderowner.Key{Scope: receipt.Scope, RequestID: "primary"}
	a := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
	target := kindidentity.DatabaseCurrentBindingTarget{
		Order: dborderowner.EffectOrder{Key: key, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()},
		Vault: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: receipt.Namespace,
			KVMount: receipt.BindingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial",
			Reference: workloaddelivery.Reference{Path: receipt.BindingMount + "/data/orders/" + source, Version: "1"}},
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID,
			MountAccessor: receipt.BindingAccessor},
		ServerSPKI: report.readback.OpenBaoServerSPKISHA256,
	}
	now := time.Now().UTC()
	read := dbordereffect.OpenBaoCurrentAuditRead{RequestID: uuid.NewString(), ReaderUID: uuid.NewString(), DeviceEpoch: uuid.NewString(),
		BeganAt: now.Add(-time.Millisecond), ReceivedAt: now}
	req := assignmentOpenBaoV2GrantRequest{ID: uuid.NewString(), ObservationID: uuid.NewString(), ActorUID: uuid.NewString(),
		Receipt: receipt, Target: target, Purpose: kindidentity.DatabaseCurrentBindingAudit, AuditRead: &read}
	grant := assignmentOpenBaoV2Grant{Request: req, WriterSessionID: uuid.NewString(), AssignmentSHA256: [32]byte{1},
		IssuedAt: now, ExpiresAt: now.Add(time.Second)}
	body, err := grant.ProofBody()
	if err != nil {
		t.Fatal(err)
	}
	grant.Proof = ed25519.Sign(private, body)
	work := kindidentity.DatabaseBindingControlRequest{Version: 1, Kind: kindidentity.DatabaseBindingRevalidate, Nonce: uuid.NewString(),
		Key: key, Generation: receipt.Generation, WriterSessionID: grant.WriterSessionID, StartedAt: now, Deadline: grant.ExpiresAt,
		Revalidate: &grant}
	result := &kindidentity.DatabaseBindingControlResult{Revalidated: true, RequestSHA256: work.SHA256(), MeasuredAt: now, ValidUntil: grant.ExpiresAt}
	body, err = result.ProofBody()
	if err != nil {
		t.Fatal(err)
	}
	result.Proof = ed25519.Sign(private, body)
	proof := assignmentOpenBaoV2ControlProof{Request: work, DatabaseBindingControlResult: result}
	wantRole, err := kindidentity.DatabaseCurrentBindingValuesRole(target)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	project := currentOpenBaoAuditProjector(key.Scope.InstallationID, "mvp", public,
		func(_ context.Context, query dbordereffect.OpenBaoCurrentAuditQuery) (dbordereffect.OpenBaoCurrentAuditResult, error) {
			calls++
			if query.Order != target.Order || query.Target.Binding != target.Binding || query.Read != read ||
				query.ReaderRole != wantRole || query.Source.DeviceEpoch != read.DeviceEpoch ||
				query.Source.MountAccessor != receipt.BindingAccessor || query.Source.NamespaceID != receipt.NamespaceID {
				return dbordereffect.OpenBaoCurrentAuditResult{}, dborderowner.ErrDenied
			}
			return dbordereffect.OpenBaoCurrentAuditResult{CreatedAt: now.Add(-time.Minute), ObservedAt: time.Now().UTC()}, nil
		})
	reply, err := project(t.Context(), proof)
	if err != nil || reply.Nonce != work.Nonce || reply.ReadID != read.RequestID || calls != 1 {
		t.Fatalf("signed grant did not select the exact read: %v", err)
	}
	for name, change := range map[string]func(*assignmentOpenBaoV2ControlProof){
		"foreign challenge": func(p *assignmentOpenBaoV2ControlProof) { p.Request.Nonce = uuid.NewString() },
		"foreign scope": func(p *assignmentOpenBaoV2ControlProof) {
			p.Request.Key.Scope.Address.EnvironmentID = "ien-00000000000000099"
		},
		"foreign read": func(p *assignmentOpenBaoV2ControlProof) {
			next, shifted := *p.Request.Revalidate, read
			shifted.RequestID = uuid.NewString()
			next.Request.AuditRead = &shifted
			p.Request.Revalidate = &next
		},
		"revoked writer session": func(p *assignmentOpenBaoV2ControlProof) { p.Request.WriterSessionID = uuid.NewString() },
		"missing revalidation": func(p *assignmentOpenBaoV2ControlProof) {
			p.DatabaseBindingControlResult = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			substituted := proof
			change(&substituted)
			if _, err := project(t.Context(), substituted); !errors.Is(err, dborderowner.ErrDenied) || calls != 1 {
				t.Fatalf("substituted request reached the audit journal: %v", err)
			}
		})
	}
}
