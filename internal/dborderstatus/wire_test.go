// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderstatus

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

func TestOwnerStatusWireBindsExactRequestAndFreshEvidence(t *testing.T) {
	b := Basis{InstallationID: "sample", RequestID: "primary", Class: "postgres-small", ControllerSubjectID: "service_account:sva00000000000000001",
		Revision: 8, AssignmentGeneration: 3, SpecDigest: "sha256:" + strings.Repeat("a", 64), ProtectedTargetsDigest: "sha256:" + strings.Repeat("b", 64)}
	b.Address.AccountID, b.Address.ProjectID = "account", "project"
	b.Address.ApplicationID, b.Address.EnvironmentID = "iap-00000000000000001", "ien-00000000000000001"
	a := b.Address
	b.SourceID = databaseidentity.SourceID(b.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, b.RequestID)
	request := OwnerStatusRequest{Version: OwnerStatusVersion, Nonce: "00000000-0000-4000-8000-000000000001", Basis: b}
	if !request.Valid(b.InstallationID) || request.Valid("foreign-installation") {
		t.Fatal("did not bind request to its installation")
	}
	now := time.Now().UTC()
	reply := OwnerStatusReply{Request: request, EvaluatedAt: now, Observation: Observation{
		Basis: b, Reason: PostgreSQLReady, SQLReachable: true,
		AdmissionDecisionID: "00000000-0000-4000-8000-000000000002", AdmissionSpecDigest: b.SpecDigest,
		AdmissionRevision: b.Revision, AdmissionAssignmentGeneration: b.AssignmentGeneration,
		ObservedAt: now.Add(-time.Second), FreshUntil: now.Add(time.Second),
	}}
	data, err := json.Marshal(reply)
	var decoded OwnerStatusReply
	if err != nil || !DecodeOwnerStatusPacket(data, &decoded) || !decoded.Valid(request) {
		t.Fatalf("rejected scoped evidence: %v", err)
	}

	const cluster = "iori-fedcba987654321001234567-pg"
	proof := contract.Ownership{
		ClusterID: "test-cluster", ClusterName: cluster, PodName: cluster + "-1",
		ClusterUID: "00000000-0000-4000-8000-000000000011", DatabaseUID: "00000000-0000-4000-8000-000000000012",
		PodUID: "00000000-0000-4000-8000-000000000013",
		Since:  now.Add(-time.Minute), ObservedAt: now.Add(-2 * time.Second), FreshUntil: now.Add(time.Second),
	}
	reply.Observation.CNPGMetrics = &proof
	if reply.Valid(request) {
		t.Fatal("ordinary status accepted an unsolicited ownership proof")
	}
	requested := request
	requested.IncludeCNPGMetrics = true
	reply.Request = requested
	if !reply.Valid(requested) {
		t.Fatal("status rejected its requested and current ownership proof")
	}
	proof.FreshUntil = now.Add(2 * time.Second)
	if reply.Valid(requested) {
		t.Fatal("proof outlived status authority")
	}
	proof.FreshUntil = reply.Observation.FreshUntil
	reply.Observation.CNPGMetrics, reply.Observation.CNPGLogs = nil, &proof
	if reply.Valid(requested) {
		t.Fatal("metrics response accepted an unsolicited logs proof")
	}
	requested.IncludeCNPGLogs = true
	if requested.Valid(b.InstallationID) {
		t.Fatal("combined metrics and logs authority was accepted")
	}
	requested.IncludeCNPGMetrics = false
	reply.Request = requested
	if !requested.Valid(b.InstallationID) || !reply.Valid(requested) {
		t.Fatal("status rejected its requested and current logs proof")
	}

	for _, tc := range []struct {
		name   string
		mutate func(*OwnerStatusReply)
	}{
		{"previous nonce", func(r *OwnerStatusReply) { r.Request.Nonce = "00000000-0000-4000-8000-000000000003" }},
		{"foreign order", func(r *OwnerStatusReply) { r.Observation.Basis.RequestID = "other" }},
		{"future revision", func(r *OwnerStatusReply) { r.Observation.AdmissionRevision++ }},
		{"absent SQL", func(r *OwnerStatusReply) { r.Observation.SQLReachable = false }},
		{"expired", func(r *OwnerStatusReply) { r.Observation.FreshUntil = r.EvaluatedAt }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := decoded
			tc.mutate(&foreign)
			if foreign.Valid(request) {
				t.Fatal("accepted mismatched owner observation")
			}
		})
	}
}
