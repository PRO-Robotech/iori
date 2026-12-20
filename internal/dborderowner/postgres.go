// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// Config pins an already enrolled owner to one Environment, infrastructure
// namespace and external Vault data prefix. Only the trusted owner uses Store.
type Config struct {
	Scope             Scope
	ClusterID         string
	NamespaceUID      string
	Vault             vaultkv.Endpoint
	VaultPathPrefix   string
	EnvironmentScoped bool
	VerifyAdmission   VerifyAdmission
	VerifyResources   VerifyResources
	VerifyPublication VerifyPublication
}

// The three physical text coordinates share one unique B-tree key.
const maxVaultCoordinateBytes = 1024

func (c Config) valid() bool {
	return c.validEnrollment() && c.VerifyAdmission != nil && c.VerifyResources != nil && c.VerifyPublication != nil
}

func (c Config) validEnrollment() bool {
	origin, err := ioriclient.NormalizeOrigin(c.Vault.Origin)
	mount := c.Vault.KVMount + "/data/"
	first, _, _ := strings.Cut(c.Vault.KVMount, "/")
	literal, _, _ := strings.Cut(mount, "/data/")
	return c.Scope.valid() && jwsv1.ValidID(c.ClusterID) && jwsv1.ValidJTI(c.NamespaceUID) &&
		c.Vault.AuthMode == vaultkv.AuthProtectedOAuth && c.Vault.Validate() == nil && err == nil && origin == c.Vault.Origin &&
		(!c.EnvironmentScoped || c.Vault.Namespace == c.Scope.openBaoNamespace()) &&
		first != "identity" && first != "cubbyhole" && literal == c.Vault.KVMount &&
		strings.HasPrefix(c.VaultPathPrefix, mount) && len(c.VaultPathPrefix) > len(mount) &&
		c.validReference(c.expectedBinding(Key{Scope: c.Scope, RequestID: "record"}).Reference)
}

func (c Config) validReference(reference workloaddelivery.Reference) bool {
	return reference.Valid() && len(c.Vault.Origin)+len(c.Vault.Namespace)+len(reference.Path) <= maxVaultCoordinateBytes
}

func (c Config) expectedBinding(key Key) Binding {
	a := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
	return Binding{SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{
		Path: c.VaultPathPrefix + "/" + source, Version: "1",
	}}
}

type Store struct {
	config Config
	pool   *pgxpool.Pool
	wal    store.WALAuthority
}

// Open connects to the external owner's schema installed from schema.sql.
// The caller configures the pool's TLS and the independent WAL authority.
func Open(ctx context.Context, configuration *pgxpool.Config, cfg Config, wal store.WALAuthority) (*Store, error) {
	if !cfg.valid() {
		return nil, ErrInvalid
	}
	return openRegistry(ctx, configuration, cfg, wal, func(ctx context.Context, conn *pgx.Conn) error {
		return checkRegistryRole(ctx, conn, cfg.Scope, false)
	})
}

// MetadataReader is the read side of the owner's registry. It uses a separate
// scoped login and exposes no admission or publication methods.
type MetadataReader struct{ store *Store }

// OpenMetadataReader requires a login enrolled with iori_db_order_metadata.
// Config supplies only the scope and infrastructure coordinates for reads.
func OpenMetadataReader(ctx context.Context, configuration *pgxpool.Config, cfg Config, wal store.WALAuthority) (*MetadataReader, error) {
	if !cfg.validEnrollment() {
		return nil, ErrInvalid
	}
	cfg.VerifyAdmission, cfg.VerifyResources, cfg.VerifyPublication = nil, nil, nil
	registry, err := openRegistry(ctx, configuration, cfg, wal, func(ctx context.Context, conn *pgx.Conn) error {
		return checkRegistryRole(ctx, conn, cfg.Scope, true)
	})
	if err != nil {
		return nil, err
	}
	return &MetadataReader{store: registry}, nil
}

func (r *MetadataReader) Close() { r.store.Close() }

func openRegistry(ctx context.Context, configuration *pgxpool.Config, cfg Config, wal store.WALAuthority,
	checkRole func(context.Context, *pgx.Conn) error,
) (*Store, error) {
	if configuration == nil || wal == nil {
		return nil, ErrInvalid
	}
	poolConfig := configuration.Copy()
	if poolConfig.ConnConfig.RuntimeParams == nil {
		poolConfig.ConnConfig.RuntimeParams = make(map[string]string)
	}
	poolConfig.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, pg_temp"
	validate := poolConfig.ConnConfig.ValidateConnect
	poolConfig.ConnConfig.ValidateConnect = func(ctx context.Context, conn *pgconn.PgConn) error {
		if err := pgconn.ValidateConnectTargetSessionAttrsPrimary(ctx, conn); err != nil {
			return ErrUnavailable
		}
		if validate != nil {
			return validate(ctx, conn)
		}
		return nil
	}
	after := poolConfig.AfterConnect
	poolConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if after != nil {
			if err := after(ctx, conn); err != nil {
				return err
			}
		}
		return checkRole(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, ErrUnavailable
	}
	return &Store{config: cfg, pool: pool, wal: wal}, nil
}

func checkRegistryRole(ctx context.Context, conn *pgx.Conn, scope Scope, metadataOnly bool) error {
	const query = `SELECT current_user = session_user
		AND pg_catalog.pg_has_role(session_user,
			(CASE WHEN $6::boolean THEN 'iori_db_order_metadata' ELSE 'iori_db_order_runtime' END)::pg_catalog.name, 'USAGE')
		AND pg_catalog.has_schema_privilege(session_user, 'iori_db_order', 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'pg_catalog.pg_control_system()', 'EXECUTE')
		AND iori_db_order.scope_matches($1,$2,$3,$4,$5)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
			WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
			AND (role.rolsuper OR role.rolbypassrls OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication
				OR role.rolname IN ('pg_database_owner','pg_read_all_data','pg_write_all_data','pg_read_server_files','pg_write_server_files','pg_execute_server_program')
				OR role.rolname = 'iori_openbao_lease_manager'
				OR ($6 AND role.rolname IN ('iori_db_order_runtime', 'iori_db_order_effect_runtime'))
				OR pg_catalog.has_schema_privilege(role.oid, 'iori_db_order', 'CREATE')
				OR pg_catalog.has_table_privilege(role.oid, 'iori_db_order.runtime_scopes', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
				OR pg_catalog.has_any_column_privilege(role.oid, 'iori_db_order.runtime_scopes', 'SELECT, INSERT, UPDATE')))
		AND (SELECT count(*) = 3 AND bool_and(rel.relkind = 'r' AND rel.relpersistence = 'p'
			AND rel.relrowsecurity AND rel.relforcerowsecurity
			AND pg_catalog.has_table_privilege(session_user, rel.oid, 'SELECT')
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles AS role
				WHERE pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
				AND (role.oid = rel.relowner OR pg_catalog.has_table_privilege(role.oid, rel.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER')
					OR pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'UPDATE')
					OR ($6 AND pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'INSERT'))))
			AND (SELECT count(*) FILTER (WHERE p.polname <> 'scoped_qualification') = 2
				AND bool_and(p.polpermissive AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) =
					'iori_db_order.scope_matches(installation_id, account_id, project_id, application_id, environment_id)'
				AND ((p.polname = 'scoped_runtime' AND p.polcmd = '*'
					AND p.polroles = ARRAY[('iori_db_order_runtime'::pg_catalog.regrole)::oid]
					AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) = pg_catalog.pg_get_expr(p.polqual, p.polrelid))
				OR (p.polname = 'scoped_metadata' AND p.polcmd = 'r'
					AND p.polroles = ARRAY[('iori_db_order_metadata'::pg_catalog.regrole)::oid] AND p.polwithcheck IS NULL)
				OR (rel.relname = 'orders' AND (` + qualificationPolicy + `))))
				FROM pg_catalog.pg_policy AS p WHERE p.polrelid = rel.oid))
			FROM pg_catalog.pg_class AS rel JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
			WHERE ns.nspname = 'iori_db_order' AND rel.relname IN ('orders','resources','publications'))
		AND (NOT $6 OR NOT EXISTS (SELECT FROM pg_catalog.pg_class AS rel
			JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
			CROSS JOIN pg_catalog.pg_roles AS role
			WHERE ns.nspname = 'iori_db_order' AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
				AND rel.relname NOT IN ('orders','resources','publications')
				AND pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
				AND (role.oid = rel.relowner OR pg_catalog.has_table_privilege(role.oid, rel.oid, 'DELETE, TRUNCATE, TRIGGER')
					OR pg_catalog.has_any_column_privilege(role.oid, rel.oid, 'SELECT, INSERT, UPDATE'))))
		AND NOT pg_catalog.has_column_privilege(session_user, 'iori_db_order.orders', 'accepted_at', 'INSERT')
		AND NOT pg_catalog.has_column_privilege(session_user, 'iori_db_order.publications', 'published_at', 'INSERT')`
	var allowed bool
	if err := conn.QueryRow(ctx, query, append(scopeArgs(scope), metadataOnly)...).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) Close() { s.pool.Close() }

func (c Config) authorizeKey(key Key) error {
	if !key.Scope.valid() || !requestIDPattern.MatchString(key.RequestID) {
		return ErrInvalid
	}
	if key.Scope != c.Scope {
		return ErrDenied
	}
	return nil
}

// ExpectedBinding derives the same logical ID and literal initial KV route as
// the registry. It validates the installed scope and needs no registry login.
func (c Config) ExpectedBinding(key Key) (Binding, error) {
	if !c.validEnrollment() {
		return Binding{}, ErrInvalid
	}
	if err := c.authorizeKey(key); err != nil {
		return Binding{}, err
	}
	return c.expectedBinding(key), nil
}

func (s *Store) authorize(key Key) error { return s.config.authorizeKey(key) }

// ExpectedBinding gives the owner bridge the one logical ID and physical KV
// location for its initial CAS0 publication. It carries no credentials.
func (s *Store) ExpectedBinding(key Key) (Binding, error) {
	if err := s.authorize(key); err != nil {
		return Binding{}, err
	}
	return s.config.expectedBinding(key), nil
}

// Accept appends a verified admission. A retry rechecks admission evidence and
// returns the original record. It never takes ownership of a conflicting order.
func (s *Store) Accept(ctx context.Context, admission Admission, proof []byte) (AcceptedOrder, error) {
	if err := s.authorize(admission.Key); err != nil {
		return AcceptedOrder{}, err
	}
	if !admission.valid() {
		return AcceptedOrder{}, ErrInvalid
	}
	evidenceDigest, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return s.config.VerifyAdmission(ctx, admission, evidence)
	})
	if err != nil {
		return AcceptedOrder{}, err
	}
	return transactWithProof(ctx, s, deadline, func(ctx context.Context, tx pgx.Tx) (AcceptedOrder, error) {
		const insert = `INSERT INTO iori_db_order.orders (` + keyColumns + `, class, attempt_id, decision_id, controller_subject_id,
			assignment_generation, spec_revision, spec_digest, targets_digest, evidence_digest)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text::uuid,$9::text::uuid,$10,$11,$12,$13,$14,$15) ON CONFLICT DO NOTHING`
		args := append(keyArgs(admission.Key), admission.Class, admission.AttemptID, admission.DecisionID, admission.ControllerSubjectID,
			admission.AssignmentGeneration, admission.SpecRevision, admission.SpecDigest, admission.ProtectedTargetsDigest, evidenceDigest)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return AcceptedOrder{}, err
		}
		accepted, err := readAccepted(ctx, tx, admission.Key)
		if err != nil {
			return AcceptedOrder{}, err
		}
		if accepted == nil || accepted.Admission != admission {
			return AcceptedOrder{}, ErrConflict
		}
		return *accepted, nil
	})
}

type orderWriteGuard struct {
	validUntil time.Time
	check      func(context.Context, pgx.Tx, AcceptedOrder) error
	enrollment databaseidentity.OpenBaoEnrollment
}

// pinResources records the reconciler's independently observed resource UIDs.
// The admission attempt and pin are immutable. Names are not resource identity.
func (s *Store) pinResources(ctx context.Context, observation ResourceAttestation, proof []byte, guard orderWriteGuard) (Resources, error) {
	key, attemptID, resources := observation.Key, observation.AttemptID, observation.Resources
	if err := s.authorize(key); err != nil {
		return Resources{}, err
	}
	if !jwsv1.ValidJTI(attemptID) || !resources.valid() {
		return Resources{}, ErrInvalid
	}
	if resources.ClusterID != s.config.ClusterID || resources.NamespaceUID != s.config.NamespaceUID {
		return Resources{}, ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, guard.validUntil)
	defer cancel()
	evidenceDigest, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return s.config.VerifyResources(ctx, observation, evidence)
	})
	if err != nil {
		return Resources{}, err
	}
	if guard.validUntil.Before(deadline) {
		deadline = guard.validUntil
	}
	return transactWithProof(ctx, s, deadline, func(ctx context.Context, tx pgx.Tx) (Resources, error) {
		accepted, err := matchingAdmission(ctx, tx, key, attemptID)
		if err != nil {
			return Resources{}, err
		}
		if err := guard.check(ctx, tx, *accepted); err != nil {
			return Resources{}, err
		}
		const insert = `INSERT INTO iori_db_order.resources
			(` + scopeColumns + `, attempt_id, cluster_id, namespace_uid, database_cluster_uid, database_uid, runtime_role_uid, evidence_digest)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8::text::uuid,$9::text::uuid,$10::text::uuid,$11::text::uuid,$12) ON CONFLICT DO NOTHING`
		args := append(attemptArgs(*accepted), resources.ClusterID, resources.NamespaceUID, resources.DatabaseClusterUID,
			resources.DatabaseUID, resources.RuntimeRoleUID, evidenceDigest)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return Resources{}, err
		}
		pinned, err := s.readResources(ctx, tx, *accepted)
		if err != nil {
			return Resources{}, err
		}
		if pinned == nil || pinned.Resources != resources {
			return Resources{}, ErrConflict
		}
		return pinned.Resources, nil
	})
}

// publish records the one initial logical version after the reconciler has
// verified PostgreSQL and the physical Vault write for these same resources.
func (s *Store) publish(ctx context.Context, observation PublicationAttestation, proof []byte, guard orderWriteGuard) (Publication, error) {
	key, attemptID, resources, binding := observation.Key, observation.AttemptID, observation.Resources, observation.Binding
	if err := s.authorize(key); err != nil {
		return Publication{}, err
	}
	if !jwsv1.ValidJTI(attemptID) || !resources.valid() || binding != s.config.expectedBinding(key) || observation.Vault != s.config.Vault ||
		observation.Enrollment != guard.enrollment ||
		!validOpenBaoEnrollment(key.Scope, observation.Vault, s.config.EnvironmentScoped, observation.Enrollment) {
		return Publication{}, ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, guard.validUntil)
	defer cancel()
	evidenceDigest, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return s.config.VerifyPublication(ctx, observation, evidence)
	})
	if err != nil {
		return Publication{}, err
	}
	if guard.validUntil.Before(deadline) {
		deadline = guard.validUntil
	}
	return transactWithProof(ctx, s, deadline, func(ctx context.Context, tx pgx.Tx) (Publication, error) {
		accepted, err := matchingAdmission(ctx, tx, key, attemptID)
		if err != nil {
			return Publication{}, err
		}
		if err := guard.check(ctx, tx, *accepted); err != nil {
			return Publication{}, err
		}
		pinned, err := s.readResources(ctx, tx, *accepted)
		if err != nil {
			return Publication{}, err
		}
		if pinned == nil {
			return Publication{}, ErrNotFound
		}
		if pinned.Resources != resources {
			return Publication{}, ErrConflict
		}
		const insert = `INSERT INTO iori_db_order.publications (` + scopeColumns + `, attempt_id, source_id, logical_version,
			vault_origin, vault_namespace, vault_kv_mount, vault_path, kv_version, evidence_digest,
			openbao_generation, openbao_namespace_id, openbao_mount_accessor)
			VALUES ($1,$2,$3,$4,$5,$6::text::uuid,$7,$8,$9,$10,$11,$12,$13::text::bigint,$14,$15,$16,$17) ON CONFLICT DO NOTHING`
		args := append(attemptArgs(*accepted), binding.SourceID, binding.LogicalVersion,
			s.config.Vault.Origin, s.config.Vault.Namespace, s.config.Vault.KVMount, binding.Reference.Path, binding.Reference.Version, evidenceDigest,
			observation.Enrollment.Generation, observation.Enrollment.NamespaceID, observation.Enrollment.MountAccessor)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return Publication{}, err
		}
		published, err := s.readPublication(ctx, tx, *accepted, pinned.Resources)
		if err != nil {
			return Publication{}, err
		}
		if published == nil || published.Binding != binding || published.Enrollment != observation.Enrollment {
			return Publication{}, ErrConflict
		}
		return *published, nil
	})
}

// Find returns a single WAL-confirmed order snapshot for the installed scope.
func (s *Store) Find(ctx context.Context, key Key) (Order, error) {
	if err := s.authorize(key); err != nil {
		return Order{}, err
	}
	return transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (Order, error) {
		accepted, err := readAccepted(ctx, tx, key)
		if err != nil {
			return Order{}, err
		}
		if accepted == nil {
			return Order{}, ErrNotFound
		}
		return s.readOrder(ctx, tx, *accepted)
	})
}

// FindBinding reads the immutable metadata for one exact logical version.
// A consumer must independently authorize its caller, selector and action.
func (s *Store) FindBinding(ctx context.Context, scope Scope, sourceID, logicalVersion string) (Publication, error) {
	if !scope.valid() || !jwsv1.ValidID(sourceID) || !jwsv1.ValidID(logicalVersion) {
		return Publication{}, ErrInvalid
	}
	if scope != s.config.Scope {
		return Publication{}, ErrDenied
	}
	return transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (Publication, error) {
		const query = `SELECT o.request_id FROM iori_db_order.orders AS o
			JOIN iori_db_order.publications AS p USING (` + scopeColumns + `, attempt_id)
			WHERE o.installation_id = $1 AND o.account_id = $2 AND o.project_id = $3 AND o.application_id = $4
				AND o.environment_id = $5 AND p.source_id = $6 AND p.logical_version = $7`
		key := Key{Scope: scope}
		if err := tx.QueryRow(ctx, query, append(scopeArgs(scope), sourceID, logicalVersion)...).Scan(&key.RequestID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return Publication{}, ErrNotFound
			}
			return Publication{}, err
		}
		accepted, err := readAccepted(ctx, tx, key)
		if err != nil || accepted == nil {
			return Publication{}, ErrUnavailable
		}
		order, err := s.readOrder(ctx, tx, *accepted)
		if err != nil || order.Publication == nil || order.Publication.Binding.SourceID != sourceID ||
			order.Publication.Binding.LogicalVersion != logicalVersion {
			return Publication{}, ErrUnavailable
		}
		return *order.Publication, nil
	})
}

const scopeColumns = `installation_id, account_id, project_id, application_id, environment_id`
const scopePredicate = `installation_id = $1 AND account_id = $2 AND project_id = $3 AND application_id = $4 AND environment_id = $5`
const keyColumns = scopeColumns + `, request_id`
const keyPredicate = scopePredicate + ` AND request_id = $6`
const attemptPredicate = scopePredicate + ` AND attempt_id = $6::text::uuid`

func scopeArgs(s Scope) []any {
	return []any{s.InstallationID, s.Address.AccountID, s.Address.ProjectID, s.Address.ApplicationID, s.Address.EnvironmentID}
}

func keyArgs(key Key) []any { return append(scopeArgs(key.Scope), key.RequestID) }

func attemptArgs(order AcceptedOrder) []any {
	return append(scopeArgs(order.Key.Scope), order.AttemptID)
}

func matchingAdmission(ctx context.Context, tx pgx.Tx, key Key, attemptID string) (*AcceptedOrder, error) {
	accepted, err := readAccepted(ctx, tx, key)
	if err != nil {
		return nil, err
	}
	if accepted == nil {
		return nil, ErrNotFound
	}
	if accepted.AttemptID != attemptID {
		return nil, ErrDenied
	}
	return accepted, nil
}

func readAccepted(ctx context.Context, tx pgx.Tx, key Key) (*AcceptedOrder, error) {
	const query = `SELECT class, attempt_id::text, decision_id::text, controller_subject_id, assignment_generation, spec_revision,
		spec_digest, targets_digest, evidence_digest, accepted_at FROM iori_db_order.orders WHERE ` + keyPredicate
	accepted := AcceptedOrder{Admission: Admission{Key: key}}
	err := tx.QueryRow(ctx, query, keyArgs(key)...).Scan(&accepted.Class, &accepted.AttemptID, &accepted.DecisionID, &accepted.ControllerSubjectID,
		&accepted.AssignmentGeneration, &accepted.SpecRevision, &accepted.SpecDigest, &accepted.ProtectedTargetsDigest,
		&accepted.EvidenceDigest, &accepted.AcceptedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !accepted.Admission.valid() || !workloaddelivery.ValidMaterialDigest(accepted.EvidenceDigest) || !validTime(accepted.AcceptedAt) {
		return nil, ErrUnavailable
	}
	accepted.AcceptedAt = accepted.AcceptedAt.UTC()
	return &accepted, nil
}

func (s *Store) readOrder(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (Order, error) {
	result := Order{Accepted: accepted}
	resources, err := s.readResources(ctx, tx, accepted)
	if err != nil || resources == nil {
		return result, err
	}
	result.Resources = &resources.Resources
	result.ResourceEvidenceDigest = resources.EvidenceDigest
	result.Publication, err = s.readPublication(ctx, tx, accepted, resources.Resources)
	return result, err
}

type resourcePin struct {
	Resources
	EvidenceDigest string
}

func (s *Store) readResources(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) (*resourcePin, error) {
	const query = `SELECT cluster_id, namespace_uid::text, database_cluster_uid::text, database_uid::text, runtime_role_uid::text, evidence_digest
		FROM iori_db_order.resources WHERE ` + attemptPredicate
	var resources resourcePin
	err := tx.QueryRow(ctx, query, attemptArgs(accepted)...).Scan(&resources.ClusterID,
		&resources.NamespaceUID, &resources.DatabaseClusterUID, &resources.DatabaseUID, &resources.RuntimeRoleUID, &resources.EvidenceDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !resources.valid() || resources.ClusterID != s.config.ClusterID || resources.NamespaceUID != s.config.NamespaceUID ||
		!workloaddelivery.ValidMaterialDigest(resources.EvidenceDigest) {
		return nil, ErrUnavailable
	}
	return &resources, nil
}

func (s *Store) readPublication(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder, resources Resources) (*Publication, error) {
	const query = `SELECT source_id, logical_version, vault_origin, vault_namespace, vault_kv_mount, vault_path, kv_version, evidence_digest, published_at,
			openbao_generation, openbao_namespace_id, openbao_mount_accessor
		FROM iori_db_order.publications WHERE ` + attemptPredicate
	result := Publication{Key: accepted.Key, AttemptID: accepted.AttemptID, Resources: resources, SourceRevision: "1",
		Vault: vaultkv.Endpoint{AuthMode: vaultkv.AuthProtectedOAuth}}
	var kvVersion int64
	err := tx.QueryRow(ctx, query, attemptArgs(accepted)...).Scan(&result.Binding.SourceID, &result.Binding.LogicalVersion,
		&result.Vault.Origin, &result.Vault.Namespace, &result.Vault.KVMount, &result.Binding.Reference.Path, &kvVersion,
		&result.EvidenceDigest, &result.PublishedAt, &result.Enrollment.Generation, &result.Enrollment.NamespaceID, &result.Enrollment.MountAccessor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	result.Binding.Reference.Version = strconv.FormatInt(kvVersion, 10)
	if err != nil || result.Vault != s.config.Vault || result.Binding != s.config.expectedBinding(accepted.Key) ||
		!validOpenBaoEnrollment(result.Key.Scope, result.Vault, s.config.EnvironmentScoped, result.Enrollment) ||
		!workloaddelivery.ValidMaterialDigest(result.EvidenceDigest) || !validTime(result.PublishedAt) ||
		result.PublishedAt.Before(accepted.AcceptedAt) {
		return nil, ErrUnavailable
	}
	result.PublishedAt = result.PublishedAt.UTC()
	result.SourceDigest, err = result.sourceDigest()
	if err != nil {
		return nil, ErrUnavailable
	}
	return &result, nil
}

func validTime(value time.Time) bool {
	return !value.IsZero() && value.Year() >= 1 && value.Year() <= 9999
}

// transactWithProof keeps the deadline on lock acquisition, SQL, COMMIT and
// independent WAL confirmation. The PostgreSQL clock check runs after any
// blocked writes and before permitting COMMIT. A COMMIT already submitted
// can still be indeterminate. Its result is recovered through the journal.
func transactWithProof[T any](ctx context.Context, s *Store, deadline time.Time, apply func(context.Context, pgx.Tx) (T, error)) (T, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	result, err := transact(ctx, s, pgx.ReadWrite, func(tx pgx.Tx) (T, error) {
		result, err := apply(ctx, tx)
		if !confirmRegistryOutcome(err) {
			return result, err
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp() < $1::timestamptz`, deadline.UTC()).Scan(&live); err != nil || !live ||
			!time.Now().Before(deadline) {
			var zero T
			return zero, ErrUnavailable
		}
		return result, err
	})
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		var zero T
		return zero, ErrUnavailable
	}
	return result, err
}

func confirmRegistryOutcome(err error) bool {
	switch err {
	case nil, ErrConflict, ErrDenied, ErrNotFound:
		return true
	default:
		return false
	}
}

func transact[T any](ctx context.Context, s *Store, mode pgx.TxAccessMode, apply func(pgx.Tx) (T, error)) (T, error) {
	isolation := pgx.ReadCommitted
	if mode == pgx.ReadOnly {
		isolation = pgx.RepeatableRead
	}
	var result T
	var outcome error
	err := store.WithWAL(ctx, s.pool, s.wal, isolation, mode, func(tx pgx.Tx) (bool, error) {
		result, outcome = apply(tx)
		if confirmRegistryOutcome(outcome) {
			return true, nil
		}
		return false, outcome
	})
	if err != nil {
		var zero T
		return zero, ErrUnavailable
	}
	return result, outcome
}
