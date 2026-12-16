// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	databaseHost = "kaname-postgres-rw.prt-kaname.svc"
	databaseUser = "kaname_migrator"
	databaseDSN  = "host=" + databaseHost + " port=5432 dbname=kaname user=" + databaseUser +
		" sslmode=verify-full sslrootcert='' sslcert='' sslkey='' passfile=/dev/null require_auth=none connect_timeout=5"
	databaseCertDir   = "/etc/kaname/postgres-tls/migrator"
	databaseCADir     = "/etc/kaname/postgres-ca"
	databasePEMLimit  = 32 << 10
	databaseWait      = 180 * time.Second
	databaseRetry     = 2 * time.Second
	databaseIOTimeout = 10 * time.Second

	// The current owner profile resolves goose_db_version first in kaname,
	// then in public. Keep pg_temp last to prevent implicit name shadowing.
	databaseSearchPath = "SET LOCAL search_path = pg_catalog, kaname, public, pg_temp"
	databaseWitnessSQL = `
SELECT control.system_identifier::text, db.oid::text, identity.phase,
       COALESCE((SELECT max(revision) FROM kaname.publication_model_revision), 0),
       origin.revision::text, origin.digest, origin.catalog_id
FROM pg_catalog.pg_control_system() AS control
CROSS JOIN pg_catalog.pg_database AS db
CROSS JOIN kaname.authority_semantic_identity AS identity
LEFT JOIN kaname.publication_model_revision AS origin ON origin.revision = 1
WHERE db.datname = current_database() AND pg_get_userbyid(db.datdba) = 'kaname_migrator'
  AND current_user = 'kaname_migrator' AND session_user = current_user
  AND identity.singleton AND NOT pg_is_in_recovery()
  AND (NOT $2::boolean OR identity.phase = 'active')
  AND EXISTS (SELECT FROM pg_catalog.pg_stat_ssl
              WHERE pid = pg_backend_pid() AND ssl AND client_dn IS NOT NULL)
  AND (SELECT count(*) FROM pg_catalog.pg_roles
       WHERE rolname IN ('kaname_runtime', 'kaname_role_writer') AND rolcanlogin
         AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)) = 2
  AND (SELECT max(version_id) FROM goose_db_version WHERE is_applied) = $1::bigint`

	databaseSetOwner   = "SET LOCAL ROLE kaname_migrator"
	databaseGrant      = "SELECT kaname.authority_protocol_grant_runtime('kaname_runtime'::regrole)"
	databaseGooseGrant = "GRANT SELECT (version_id, is_applied) ON TABLE goose_db_version TO kaname_runtime"

	databaseDrain        = "SELECT kaname.authority_protocol_drain()"
	databaseInstallGroup = "SELECT kaname.authority_group_create_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole)"
	databaseInstallAcct  = "SELECT kaname.authority_account_create_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole)"
	databaseInstallUser  = "SELECT kaname.authority_metadata_user_install_v1('kaname_runtime'::regrole, 'kaname_role_writer'::regrole, true)"
)

var databaseInvalidWitness = errors.New("invalid Kaname publication database witness")
var databaseSQLState = regexp.MustCompile(`^[A-Z0-9]{5}$`)

type databaseWitness struct {
	SystemID    string         `json:"systemIdentifier"`
	DatabaseOID string         `json:"databaseOID"`
	Phase       string         `json:"phase"`
	Head        int64          `json:"head"`
	Origin      *receiptOrigin `json:"origin"`
}

type databaseTxStarter interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type databaseSession interface {
	databaseTxStarter
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// RunDatabase runs a fixed Kaname publication phase against the Kind CNPG
// primary using the mounted migrator certificate and the dedicated CA.
func RunDatabase(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("expected one Kaname database phase: inspect, prepare, seats or confirm")
	}
	phase := args[0]
	switch phase {
	case "inspect", "prepare", "seats", "confirm":
	default:
		return errors.New("expected one Kaname database phase: inspect, prepare, seats or confirm")
	}

	work, err := os.OpenRoot("/work")
	if err != nil {
		return errors.New("could not open the publication work volume")
	}
	defer work.Close()

	readOnly := phase == "inspect" || phase == "confirm"
	var inspected databaseWitness
	if !readOnly {
		mode, err := databaseReadMode(work)
		if err != nil || mode == "sealed" {
			return err
		}
		err = receiptReadJSON(work, "inspect.json", &inspected, "systemIdentifier", "databaseOID", "phase", "head", "origin")
		if err != nil || !inspected.valid(false) {
			return errors.New("database writes require the inspected Kaname publication database")
		}
	}

	owner, err := os.OpenRoot("/owner")
	if err != nil {
		return errors.New("could not open the publication owner volume")
	}
	defer owner.Close()
	version, err := databaseReadVersion(owner)
	if err != nil {
		return err
	}
	cfg, err := databaseOpenConfig(databaseCADir, databaseCertDir)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, databaseWait)
	defer cancel()
	if readOnly {
		witness, err := databaseAwaitWitness(ctx, cfg, version, phase == "confirm")
		if err != nil {
			return err
		}
		return databaseWriteWitness(work, phase+".json", witness)
	}
	return databaseApply(ctx, cfg, phase, version, inspected)
}

func databaseReadMode(work *os.Root) (string, error) {
	raw, err := receiptReadFile(work, "mode", 16)
	if err != nil {
		return "", errors.New("could not read the Kaname publication mode")
	}
	switch mode := strings.TrimSuffix(string(raw), "\n"); mode {
	case "unpublished", "published", "sealed":
		return mode, nil
	default:
		return "", errors.New("invalid Kaname publication mode")
	}
}

func databaseReadVersion(owner *os.Root) (int64, error) {
	raw, err := receiptReadFile(owner, "migration-version", 24)
	if err != nil {
		return 0, errors.New("could not read the Kaname migration version")
	}
	text := strings.TrimSuffix(string(raw), "\n")
	version, err := strconv.ParseInt(text, 10, 64)
	if err != nil || version <= 0 || len(text) != 14 || strconv.FormatInt(version, 10) != text {
		return 0, errors.New("invalid Kaname migration version")
	}
	return version, nil
}

func databaseOpenConfig(caDir, certDir string) (*pgx.ConnConfig, error) {
	// pgx processes PG* settings and service/passfiles before returning its
	// configuration. This profile accepts only the fixed mounted identity.
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "PG") && value != "" {
			return nil, errors.New("Kaname database does not accept PostgreSQL environment overrides")
		}
	}
	cfg, err := pgx.ParseConfig(databaseDSN)
	if err != nil {
		return nil, errors.New("could not configure the fixed Kaname PostgreSQL connection")
	}
	tlsConfig, err := databaseTLS(caDir, certDir)
	if err != nil {
		return nil, err
	}
	cfg.TLSConfig = tlsConfig
	return cfg, nil
}

func databaseTLS(caDir, certDir string) (*tls.Config, error) {
	ca, err := os.OpenRoot(caDir)
	if err != nil {
		return nil, errors.New("could not open the Kaname PostgreSQL trust volume")
	}
	defer ca.Close()
	caPEM, err := receiptReadFile(ca, "ca.crt", databasePEMLimit)
	if err != nil {
		return nil, errors.New("could not read the Kaname PostgreSQL CA")
	}
	caPEM = bytes.TrimSpace(caPEM)
	block, rest := pem.Decode(caPEM)
	if !bytes.HasPrefix(caPEM, []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("Kaname PostgreSQL requires one PEM CA certificate")
	}
	anchor, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !anchor.BasicConstraintsValid || !anchor.IsCA || anchor.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid Kaname PostgreSQL CA certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)

	client, err := os.OpenRoot(certDir)
	if err != nil {
		return nil, errors.New("could not open the Kaname PostgreSQL migrator TLS volume")
	}
	defer client.Close()
	keyMode, err := client.Stat("tls.key")
	if err != nil || keyMode.Mode().Perm()&0o037 != 0 {
		return nil, errors.New("Kaname PostgreSQL requires a protected migrator key")
	}
	certificate, err := receiptReadFile(client, "tls.crt", databasePEMLimit)
	if err != nil {
		return nil, errors.New("could not read the Kaname PostgreSQL migrator certificate")
	}
	key, err := receiptReadFile(client, "tls.key", databasePEMLimit)
	if err != nil {
		return nil, errors.New("could not read the Kaname PostgreSQL migrator key")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || pair.Leaf.Subject.CommonName != databaseUser ||
		len(pair.Leaf.ExtKeyUsage) != 1 || len(pair.Leaf.UnknownExtKeyUsage) != 0 || pair.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		return nil, errors.New("invalid Kaname PostgreSQL migrator TLS identity")
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, errors.New("Kaname PostgreSQL migrator certificate is outside the pinned CA")
	}
	return &tls.Config{ServerName: databaseHost, RootCAs: roots, MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{pair}}, nil
}

func databaseAwaitWitness(ctx context.Context, cfg *pgx.ConnConfig, version int64, confirm bool) (databaseWitness, error) {
	var lastErr error
	for attempt := 0; attempt < 90 && ctx.Err() == nil; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, databaseIOTimeout)
		conn, err := pgx.ConnectConfig(attemptCtx, cfg)
		if err == nil {
			witness, readErr := databaseProbe(attemptCtx, conn, version, confirm)
			databaseClose(conn)
			if readErr == nil {
				cancel()
				return witness, nil
			}
			err = readErr
		}
		cancel()
		lastErr = err
		if errors.Is(err, databaseInvalidWitness) {
			return databaseWitness{}, err
		}
		if attempt < 89 {
			timer := time.NewTimer(databaseRetry)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
	}
	return databaseWitness{}, databaseError("Kaname schema or PostgreSQL LOGIN roles are not ready", lastErr)
}

func databaseProbe(ctx context.Context, db databaseTxStarter, version int64, confirm bool) (databaseWitness, error) {
	var witness databaseWitness
	err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, databaseSearchPath); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, databaseWitnessSQL, version, confirm)
		if err != nil {
			return err
		}
		witness, err = pgx.CollectExactlyOneRow(rows, databaseScanWitness)
		if errors.Is(err, pgx.ErrTooManyRows) || (err == nil && !witness.valid(confirm)) {
			return databaseInvalidWitness
		}
		return err
	})
	return witness, err
}

func databaseScanWitness(row pgx.CollectableRow) (databaseWitness, error) {
	var witness databaseWitness
	var revision, digest, catalog *string
	err := row.Scan(&witness.SystemID, &witness.DatabaseOID, &witness.Phase, &witness.Head, &revision, &digest, &catalog)
	if err != nil {
		return databaseWitness{}, err
	}
	if revision == nil && digest == nil && catalog == nil {
		return witness, nil
	}
	if revision == nil || digest == nil || catalog == nil {
		return databaseWitness{}, databaseInvalidWitness
	}
	witness.Origin = &receiptOrigin{Revision: *revision, Digest: *digest, Catalog: *catalog}
	return witness, nil
}

func (w databaseWitness) valid(confirm bool) bool {
	system, systemErr := strconv.ParseInt(w.SystemID, 10, 64)
	oid, oidErr := strconv.ParseUint(w.DatabaseOID, 10, 32)
	if systemErr != nil || system == 0 || strconv.FormatInt(system, 10) != w.SystemID ||
		oidErr != nil || oid == 0 || strconv.FormatUint(oid, 10) != w.DatabaseOID || w.Head < 0 {
		return false
	}
	switch w.Phase {
	case "uninitialized", "prepared", "transition", "active":
	default:
		return false
	}
	if confirm && (w.Phase != "active" || w.Head == 0) {
		return false
	}
	if w.Head == 0 {
		return w.Origin == nil
	}
	return w.Origin != nil && w.Origin.Revision == "1" && receiptDigest.MatchString(w.Origin.Digest) &&
		receiptSHA256.MatchString(w.Origin.Catalog)
}

func databaseWriteWitness(work *os.Root, name string, witness databaseWitness) error {
	raw, err := json.Marshal(witness)
	if err != nil {
		return databaseInvalidWitness
	}
	stage := ".database-" + rand.Text()
	failure := errors.New("could not write the Kaname publication database witness")
	file, err := work.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return failure
	}
	defer work.Remove(stage)
	writeErr := file.Chmod(0o644)
	if writeErr == nil {
		_, writeErr = file.Write(append(raw, '\n'))
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || work.Rename(stage, name) != nil {
		return failure
	}
	return nil
}

func databaseApply(ctx context.Context, cfg *pgx.ConnConfig, phase string, version int64, inspected databaseWitness) error {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return databaseError("could not connect to the Kaname PostgreSQL primary", err)
	}
	defer databaseClose(conn)

	current, err := databaseProbe(ctx, conn, version, phase == "seats")
	if err != nil {
		return databaseError("could not confirm the Kaname database before publication writes", err)
	}
	if current.SystemID != inspected.SystemID || current.DatabaseOID != inspected.DatabaseOID ||
		current.Head > 1 || (phase == "seats" && current.Head != 1) {
		return errors.New("the Kaname database identity or publication head changed before installation")
	}
	return databaseExecPhase(ctx, conn, phase)
}

func databaseExecPhase(ctx context.Context, db databaseSession, phase string) error {
	var statements []string
	switch phase {
	case "prepare":
		// The runtime and writer LOGIN roles belong to CNPG. The migrator only
		// grants the authority protocol and version readback to the existing role.
		statements = []string{databaseSetOwner, databaseGrant, databaseSearchPath, databaseGooseGrant}
	case "seats":
		statements = []string{databaseDrain, databaseInstallGroup, databaseInstallAcct}
	default:
		return errors.New("invalid Kaname database write phase")
	}
	err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		for _, statement := range statements {
			if _, err := tx.Exec(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return databaseError("Kaname PostgreSQL "+phase+" transaction failed", err)
	}
	if phase == "seats" {
		// Metadata installation acquires its own drain in a fresh transaction.
		if _, err := db.Exec(ctx, databaseInstallUser); err != nil {
			return databaseError("Kaname PostgreSQL user metadata seat installation failed", err)
		}
	}
	return nil
}

func databaseClose(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}

func databaseError(operation string, cause error) error {
	var server *pgconn.PgError
	if errors.As(cause, &server) && databaseSQLState.MatchString(server.Code) {
		return fmt.Errorf("%s (SQLSTATE %s)", operation, server.Code)
	}
	return errors.New(operation)
}
