// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationNativeProfileUsesOrderScopedClientCertificates(t *testing.T) {
	cfg, _, draft, _ := cnpgOrderRuntimeHBAFixture(t)
	profile := cfg.Profile
	targets, err := CNPGMigrationOrderTargets(profile, draft.Order)
	if err != nil {
		t.Fatal(err)
	}
	seen := testCNPGMigrationNativeObservation(t, profile, draft.Order, draft.ServerTrust.TLSSecret, time.Now().UTC().Add(time.Hour))
	objects, err := DraftCNPGMigrationNativeObjects(profile, draft.Order, seen)
	if err != nil {
		t.Fatal(err)
	}
	cluster := jsonObject(objects[cnpgClusterIndex].Object)["spec"].(map[string]any)
	certificates := cluster["certificates"].(map[string]any)
	if certificates["serverCASecret"] != profile.AccountCA.CASecret.Name || certificates["clientCASecret"] != profile.AccountCA.CASecret.Name ||
		certificates["replicationTLSSecret"] != targets.Replication.Name || certificates["serverTLSSecret"] != targets.ServerTrust.TLSSecret.Name {
		t.Fatalf("unexpected one-CA certificate configuration: %v", certificates)
	}
	postgres := cluster["postgresql"].(map[string]any)
	if !reflect.DeepEqual(postgres["pg_ident"], []any{
		"cnpg_streaming_replica " + targets.Replication.CommonName + " streaming_replica",
		CNPGMigrationBrokerRole + " " + targets.Broker.CommonName + " " + CNPGMigrationBrokerRole,
	}) || !reflect.DeepEqual(postgres["pg_hba"], []any{
		"hostssl application iori_example_app all scram-sha-256",
		"host all iori_example_app all reject",
		"hostssl application iori_migration_broker all cert map=iori_migration_broker",
		"host all iori_migration_broker all reject",
		"hostssl application +iori_schema_migrator all scram-sha-256",
		"host all +iori_schema_migrator all reject",
		"host all bootstrap_owner all reject",
	}) {
		t.Fatalf("unexpected order-scoped HBA or client identity mapping: %v", postgres)
	}
	database := jsonObject(objects[cnpgDatabaseIndex].Object)["spec"].(map[string]any)
	schema := database["schemas"].([]any)[0].(map[string]any)
	schemaOwner := jsonObject(objects[cnpgMigrationIndex].Object)["spec"].(map[string]any)
	if database["owner"] != "postgres" || schema["owner"] != cnpgMigrationSchemaOwner || schemaOwner["login"] != false ||
		schemaOwner["inherit"] != false || schemaOwner["password"].(map[string]any)["mode"] != "setNull" ||
		!reflect.DeepEqual(objects[cnpgRuntimeIndex], draft.Objects[cnpgRuntimeIndex]) {
		t.Fatal("profile changed the permanent runtime role or assigned database ownership to a job")
	}

	for _, test := range []struct {
		name  string
		alter func(*CNPGMigrationNativeObservation)
	}{
		{"mutable bootstrap", func(o *CNPGMigrationNativeObservation) { o.BootstrapIsImmutable = false }},
		{"bootstrap SQL changed", func(o *CNPGMigrationNativeObservation) { o.BootstrapSQLSHA256 = domainDigest("fixture", nil) }},
		{"server Secret swapped", func(o *CNPGMigrationNativeObservation) { o.ServerTLSSecret.Name = "different-server" }},
		{"another broker common name", func(o *CNPGMigrationNativeObservation) { o.Broker.Target.CommonName = "different-broker" }},
		{"different CA", func(o *CNPGMigrationNativeObservation) { o.Broker.RootDERSHA256 = domainDigest("fixture", nil) }},
		{"client private material collocated", func(o *CNPGMigrationNativeObservation) { o.Broker.Secret.UID = o.Replication.Secret.UID }},
		{"same leaf", func(o *CNPGMigrationNativeObservation) { o.Broker.LeafDERSHA256 = o.Replication.LeafDERSHA256 }},
		{"unexpected certificate writer", func(o *CNPGMigrationNativeObservation) { o.Broker.SecretWriter.UID = uid(90) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := seen
			test.alter(&changed)
			if _, err := DraftCNPGMigrationNativeObjects(profile, draft.Order, changed); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("unconfirmed order bootstrap was accepted: %v", err)
			}
		})
	}
	other := draft.Order
	other.DecisionID = uid(95)
	if _, err := DraftCNPGMigrationNativeObjects(profile, other, seen); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("order reused another cluster's client certificates: %v", err)
	}
}

func testCNPGMigrationNativeObservation(t *testing.T, profile CNPGOrderPlanProfile, order dborderowner.EffectOrder,
	server CNPGMaterialItem, expires time.Time,
) CNPGMigrationNativeObservation {
	t.Helper()
	targets, err := CNPGMigrationOrderTargets(profile, order)
	if err != nil {
		t.Fatal(err)
	}
	client := func(target CNPGMigrationClientTarget, start int) CNPGMigrationClientObservation {
		return CNPGMigrationClientObservation{Target: target, Certificate: CNPGMaterialItem{Name: target.Name, UID: uid(start)},
			Request: CNPGMaterialItem{Name: target.Name + "-1", UID: uid(start + 1)}, Secret: CNPGMaterialItem{Name: target.Name, UID: uid(start + 2)},
			IssuerUID: uid(start + 3), SecretWriter: profile.AccountCA.TLSSecretWriter, RootDERSHA256: profile.AccountCA.RootDERSHA256,
			LeafDERSHA256: domainDigest("fixture", []byte(target.CommonName)), NotAfter: expires.UTC()}
	}
	return CNPGMigrationNativeObservation{BootstrapConfigMap: CNPGMaterialItem{Name: CNPGMigrationBootstrapConfigMap, UID: uid(70)},
		BootstrapSQLSHA256: CNPGMigrationBootstrapSHA256(), BootstrapIsImmutable: true, ServerTLSSecret: server,
		Replication: client(targets.Replication, 71), Broker: client(targets.Broker, 75)}
}
