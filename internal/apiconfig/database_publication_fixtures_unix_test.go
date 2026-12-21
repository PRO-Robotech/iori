//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func testWriterPublication(profile dborderbridge.NativeDatabaseProviderProfileSession, pin databaseidentity.OpenBaoEnrollment) dborderowner.Publication {
	s := profile.Scope
	a := s.Address
	const request = "primary"
	source := databaseidentity.SourceID(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, request)
	vault := profile.Vault
	vault.KVMount = "iori-d5-kv"
	return dborderowner.Publication{
		Key: dborderowner.Key{Scope: s, RequestID: request}, AttemptID: uuid.NewString(),
		Resources: dborderowner.Resources{ClusterID: profile.ClusterID, NamespaceUID: profile.ProviderNamespaceUID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{
			Path: vault.KVMount + "/data/orders/" + source, Version: "1"}},
		Vault: vault, Enrollment: pin, SourceRevision: "1",
		SourceDigest: "sha256:" + strings.Repeat("a", 64), EvidenceDigest: "sha256:" + strings.Repeat("b", 64),
		PublishedAt: time.Now().UTC().Add(-time.Minute),
	}
}

func cnpgMigrationProofFixture() (dbordereffect.CNPGMigrationApproval, func() dborderbridge.NativeMigrationDatabaseObservation) {
	scope := metadataDispatchScope("account")
	addr := scope.Address
	now := time.Now().UTC().Truncate(time.Second)
	digest := func(ch string) string { return "sha256:" + strings.Repeat(ch, 64) }
	ns := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: uuid.NewString()}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "primary"}, AttemptID: uuid.NewString(), DecisionID: uuid.NewString()}
	database := dbordereffect.CNPGMigrationDatabase{
		Order: order, Namespace: ns, Resources: dborderowner.Resources{NamespaceUID: ns.NamespaceUID, ClusterID: ns.ClusterID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, addr.AccountID, addr.ProjectID, addr.ApplicationID, addr.EnvironmentID, order.Key.RequestID),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute)), SourceRevision: "1", SourceDigest: digest("a"), ProviderPlanDigest: digest("b"),
	}
	addr.EnvironmentID = "ien-00000000000000002"
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: addr, ComponentID: "migrate", RunKey: "migration.1"}
	job := dbordereffect.CNPGMigrationJob{Key: key, SpecDigest: digest("c"), DefinitionDigest: digest("d"), ImageDigest: digest("e"),
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, Address: addr, OwnerID: "owner", TargetID: "native-jobs"},
			ControllerID: "controller", Open: true, Pair: jobledger.Pair{Generation: 2, Revision: 3, TargetsDigest: digest("f")}}}
	approval := dbordereffect.CNPGMigrationApproval{Target: dbordereffect.CNPGMigrationTarget{Job: job, Database: database},
		DecisionID: uuid.NewString(), SubjectID: "user:usr00000000000000001", IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	return approval, func() dborderbridge.NativeMigrationDatabaseObservation {
		now := time.Now().UTC()
		return dborderbridge.NativeMigrationDatabaseObservation{Database: database, ServerLeafDERSHA256: digest("1"),
			ObservedAt: now, FreshUntil: now.Add(time.Second), ValidUntil: now.Add(3 * time.Minute)}
	}
}

func directoryWireJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assignmentAdmissionProviderTestServe(t *testing.T, server *http.Server) *httptest.Server {
	t.Helper()
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS, endpoint.Config.ErrorLog = server.TLSConfig, server.ErrorLog
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	return endpoint
}
