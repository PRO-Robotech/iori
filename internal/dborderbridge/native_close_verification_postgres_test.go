// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativeCloseVerifierPostgres(t *testing.T) {
	path := os.Getenv("IORI_DL01_SOCKET")
	if path == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	if !filepath.IsAbs(path) {
		t.Fatal("the fixture must use its private Unix socket")
	}
	ctx := t.Context()
	const operator = "iori_dl01_admin"
	const database = "iori_close_verifier_test"
	const reader = "iori_close_verifier_readonly"
	base, err := pgxpool.ParseConfig("host=" + path + " port=5432 user=" + operator + " dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := pgxpool.NewWithConfig(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cluster.Close)
	var isolated, hadQualificationRole bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	if err := cluster.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iori_db_order_qualification')`).Scan(&hadQualificationRole); err != nil {
		t.Fatal(err)
	}
	execute := func(pool *pgxpool.Pool, query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	execute(cluster, `DO $$ DECLARE name text; BEGIN
		FOREACH name IN ARRAY ARRAY['iori_db_order_runtime','iori_db_order_metadata','iori_db_order_effect_runtime','iori_db_order_qualification']
		LOOP IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name) THEN
			EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT', name);
		END IF; END LOOP;
	END $$`)
	execute(cluster, "CREATE ROLE "+reader+" LOGIN IN ROLE iori_db_order_qualification")
	execute(cluster, "CREATE DATABASE "+database)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		commands := []string{"DROP DATABASE " + database, "DROP ROLE " + reader}
		if !hadQualificationRole {
			commands = append(commands, "DROP ROLE iori_db_order_qualification")
		}
		for _, command := range commands {
			if _, err := cluster.Exec(ctx, command); err != nil {
				t.Error(err)
			}
		}
	})
	operatorDB := base.Copy()
	operatorDB.ConnConfig.Database = database
	admin, err := pgxpool.NewWithConfig(ctx, operatorDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	execute(admin, "CREATE SCHEMA iori_db_order")
	for _, file := range []string{"schema.sql", "effects.sql", "qualification.sql"} {
		data, err := os.ReadFile(filepath.Join("..", "dborderowner", file))
		if err != nil {
			t.Fatal(err)
		}
		execute(admin, string(data), pgx.QueryExecModeSimpleProtocol)
	}
	scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	coords := []any{scope.InstallationID, scope.Address.AccountID, scope.Address.ProjectID, scope.Address.ApplicationID, scope.Address.EnvironmentID}
	execute(admin, `INSERT INTO iori_db_order.runtime_scopes
		(login_oid,login_name,installation_id,account_id,project_id,application_id,environment_id)
		SELECT oid,rolname,$1,$2,$3,$4,$5 FROM pg_catalog.pg_roles WHERE rolname = $6`, append(coords, reader)...)
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "database"},
		AttemptID: effectSigningUID(101), DecisionID: effectSigningUID(102)}
	const subject = "service_account:controller"
	digest := "sha256:" + strings.Repeat("a", 64)
	execute(admin, `INSERT INTO iori_db_order.orders
		(installation_id,account_id,project_id,application_id,environment_id,request_id,class,attempt_id,decision_id,
		 controller_subject_id,assignment_generation,spec_revision,spec_digest,targets_digest,evidence_digest)
		VALUES ($1,$2,$3,$4,$5,$6,'postgres-small',$7::text::uuid,$8::text::uuid,$9,1,1,$10,$10,$10)`,
		append(coords, order.Key.RequestID, order.AttemptID, order.DecisionID, subject, digest)...)
	vault := vaultkv.Endpoint{Origin: "https://bao.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth,
		Namespace: databaseidentity.OpenBaoNamespace(scope.InstallationID, scope.Address.AccountID, scope.Address.ProjectID,
			scope.Address.ApplicationID, scope.Address.EnvironmentID)}
	settings := dborderproof.Settings{Scope: scope, Audience: "database-authority", ControllerSubjectID: subject, EnvironmentScoped: true,
		CNPGWriter:    dborderproof.Principal{Name: "cnpg-writer", UID: effectSigningUID(103)},
		BindingWriter: dborderproof.Principal{Name: "bao-writer", UID: effectSigningUID(104)},
		ClusterID:     "database-cluster", NamespaceUID: effectSigningUID(105), Vault: vault}
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pin := dborderproof.VerificationKey{Issuer: "operator", KeyID: "close", PublicKey: private.Public().(ed25519.PublicKey)}
	wal := new(closeVerifierTestWAL)
	if _, err := OpenNativeCloseVerifier(ctx, operatorDB, wal, settings, pin); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("close reader opened using the SQL administrator: %v", err)
	}
	config := operatorDB.Copy()
	config.ConnConfig.User = reader
	verifier, err := OpenNativeCloseVerifier(ctx, config, wal, settings, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Close)
	operatorKey := dborderproof.SigningKey{Issuer: pin.Issuer, KeyID: pin.KeyID, PrivateKey: private}
	operatorProof := func(wanted dborderowner.EffectOrder) []byte {
		t.Helper()
		signer, err := dborderproof.NewSigner(settings, dborderproof.CloseRole, operatorKey, dborderproof.Checks{
			Close: func(context.Context, dborderowner.EffectOrder) (bool, time.Time, error) {
				return true, time.Now().Add(10 * time.Second), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		proof, err := signer.SignClose(ctx, wanted)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	proof := operatorProof(order)
	verify := func(got dborderowner.EffectOrder, proof []byte, allow bool, want error) {
		t.Helper()
		result, err := verifier.Verify(ctx, got, proof)
		if !errors.Is(err, want) || allow == result.ValidUntil.IsZero() {
			t.Fatalf("verify: validity %v, error %v, want allow %v, error %v", result.ValidUntil, err, allow, want)
		}
	}
	verify(order, proof, true, nil)
	verify(order, []byte("request to close"), false, nil)
	wrong := order
	wrong.DecisionID = effectSigningUID(99)
	verify(wrong, operatorProof(wrong), false, nil)
	state, err := verifier.reader.Read(ctx, order)
	if err != nil || state.Closed {
		t.Fatalf("close verifier mutated the effect journal: %+v, %v", state, err)
	}
	execute(admin, `INSERT INTO iori_db_order.effect_closures
		(installation_id,account_id,project_id,application_id,environment_id,attempt_id,proof_digest)
		VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7)`, append(coords, order.AttemptID, digest)...)
	verify(order, proof, true, nil)
	wal.unavailable = true
	verify(order, proof, false, dborderowner.ErrUnavailable)
	wal.unavailable = false
	execute(admin, "REVOKE iori_db_order_qualification FROM "+reader)
	verify(order, proof, false, dborderowner.ErrUnavailable)
}

type closeVerifierTestWAL struct{ unavailable bool }

func (*closeVerifierTestWAL) Open(_ context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary.NodeName != "iori-dl01" || primary.ServerAddress != "" || primary.SystemIdentifier == "" {
		return store.WALApproval{}, dborderowner.ErrUnavailable
	}
	return store.WALApproval{Generation: 1, Primary: primary, Standby: "test-standby"}, nil
}

func (w *closeVerifierTestWAL) Confirm(_ context.Context, approval store.WALApproval, boundary store.WALBoundary) error {
	if w.unavailable || approval.Primary != boundary.Primary || boundary.InsertLSN == "" {
		return dborderowner.ErrUnavailable
	}
	return nil
}
