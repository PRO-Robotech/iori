// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/store"
)

// A nonzero result names one exact installed login on the observed primary.
// ObservedAt predates the catalog statement and all subsequent topology checks.
type DatabaseGrant struct {
	Contract              store.DatabaseContract
	DatabaseOID, LoginOID uint32
	ObservedAt            time.Time
}

// A value copy keeps an in-flight publication independent of the next refresh.
type DatabaseGrants [len(databaseGrantChecks)]DatabaseGrant

type grantCheck func(context.Context, store.QueryRower) (uint32, uint32, error)

func routeGrantCheck(contract store.DatabaseContract) grantCheck {
	return func(ctx context.Context, db store.QueryRower) (uint32, uint32, error) {
		return store.ObserveVaultRouteGrants(ctx, db, contract)
	}
}

type contractCheck struct {
	contract store.DatabaseContract
	check    grantCheck
}

var workloadPlanGrantCheck = contractCheck{store.ContractWorkloadPlan, store.ObserveWorkloadPlanGrants}

var databaseGrantChecks = [...]contractCheck{
	// Publish the API logins first even when several optional journal
	// statements consume their full server-side timeout.
	{store.ContractAPIRuntime, store.ObserveAPIRuntimeGrants},
	{store.ContractCLILogin, store.ObserveCLILoginGrants},
	{store.ContractAPIReport, store.ObserveAPIReportGrants},
	{store.ContractFenceReader, store.ObserveFenceReaderGrants},
	{store.ContractVaultRoute, routeGrantCheck(store.ContractVaultRoute)},
	{store.ContractVaultWorkloadGuard, routeGrantCheck(store.ContractVaultWorkloadGuard)},
	{store.ContractProjectionReader, store.ObserveProjectionReaderGrants},
	{store.ContractWorkloadSnapshot, store.ObserveWorkloadSnapshotGrants},
	{store.ContractDeploymentAdmission, store.ObserveDeploymentAdmissionGrants},
	workloadPlanGrantCheck,
	{store.ContractJobReceiptWrite, store.ObserveJobReceiptWriteGrants},
	{store.ContractJobReceiptRead, store.ObserveJobReceiptReadGrants},
	{store.ContractJobPlan, store.ObserveJobPlanGrants},
	{store.ContractBindingLease, store.ObserveBindingLeaseGrants},
	{store.ContractJobPod, store.ObserveJobPodGrants},
	{store.ContractJobActivation, store.ObserveJobActivationGrants},
	{store.ContractJobMigration, store.ObserveJobMigrationGrants},
	{store.ContractJobOutcome, store.ObserveJobOutcomeGrants},
	{store.ContractJobMigrationReader, store.ObserveJobMigrationReaderGrants},
}

// The server interrupts each slow statement without disconnecting the
// observed primary. Keep a separate bound on the complete round trip and
// reserve time for the final topology and admission checks.
const (
	catalogStatementTimeout = 50 * time.Millisecond
	// Multiple slow or missing optional contracts must not lengthen a pass
	// beyond the freshness budget of an already observed grant.
	catalogObservationTimeout = 900 * time.Millisecond
)

func databaseGrantChecksFor(database string) []contractCheck {
	if database == "iori" {
		return databaseGrantChecks[:]
	}
	// A separately configured PostgreSQL backend can publish its plan
	// journals. Runtime contracts belong to the installation database.
	return []contractCheck{workloadPlanGrantCheck}
}

func observeDatabaseGrants(ctx context.Context, conn *pgx.Conn) DatabaseGrants {
	if conn == nil {
		return DatabaseGrants{}
	}
	return observeGrantSet(ctx, conn, databaseGrantChecksFor(conn.Config().Database))
}

func observeGrantSet(ctx context.Context, conn *pgx.Conn, checks []contractCheck) DatabaseGrants {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= catalogObservationTimeout+catalogStatementTimeout {
		return DatabaseGrants{}
	}
	queryCtx, cancel := context.WithTimeout(ctx, catalogObservationTimeout)
	defer cancel()
	tx, err := conn.BeginTx(queryCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return DatabaseGrants{}
	}
	// The setting is transaction-local and cannot relax a stricter limit.
	_, err = tx.Exec(queryCtx, `SELECT pg_catalog.set_config('statement_timeout', $1, true)
		FROM pg_catalog.pg_settings
		WHERE name='statement_timeout' AND (setting::bigint = 0 OR setting::bigint > $2)`,
		catalogStatementTimeout.String(), catalogStatementTimeout.Milliseconds())
	if err == nil {
		_, err = tx.Exec(queryCtx, "SAVEPOINT catalog_read")
	}
	var grants DatabaseGrants
	if err == nil {
		grants = readGrantSet(queryCtx, tx, checks, func() error {
			_, err := tx.Exec(queryCtx, "ROLLBACK TO SAVEPOINT catalog_read")
			return err
		})
	}
	if err := tx.Rollback(queryCtx); err != nil || queryCtx.Err() != nil {
		return DatabaseGrants{}
	}
	return grants
}

func readGrantSet(ctx context.Context, db store.QueryRower, checks []contractCheck, recoverQuery func() error) (grants DatabaseGrants) {
	for i, entry := range checks {
		if ctx.Err() != nil {
			return DatabaseGrants{}
		}
		// Reserve one statement budget for the next query and another for
		// savepoint recovery and rollback. Never reuse an omitted grant
		// from a previous pass. An actual transaction error fails closed.
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 2*catalogStatementTimeout {
			break
		}
		start := time.Now()
		database, login, err := entry.check(ctx, db)
		if err != nil || database == 0 || login == 0 {
			// A SQL error aborts the transaction until the savepoint is restored.
			if recoverQuery() != nil {
				return DatabaseGrants{}
			}
			continue
		}
		grants[i] = DatabaseGrant{Contract: entry.contract, DatabaseOID: database, LoginOID: login, ObservedAt: start}
	}
	return grants
}
