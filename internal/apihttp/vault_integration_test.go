// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/maintenancehttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	w3Secrets = "/iori/v1/secrets"
	w3Configs = "/iori/v1/configs"
)

var w3VaultAddress = store.Address{
	AccountID: fixtureAccount, ProjectID: fixtureProject, ApplicationID: fixtureApplication, EnvironmentID: fixtureEnvironment,
}

type w3VaultAuthority struct {
	*testAuthorities
	mu            sync.Mutex
	registrations map[string]service.VaultRegistrationQuery
	readValues    bool
	deleteItems   bool
	maintenance   bool
}

func (a *w3VaultAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	if actor.SubjectID == "user:dl01" && actor.ClientID == "dl01" {
		switch relation {
		case "v_createsecret", "v_listsecrets", "v_createconfig":
			return object == "iori_environment:"+fixtureEnvironment, nil
		case "v_closevaultintent", "v_readaudit":
			a.mu.Lock()
			defer a.mu.Unlock()
			return a.maintenance && object == "iori_environment:"+fixtureEnvironment, nil
		case "v_readsecret", "v_readsecretvalue", "v_readconfig", "v_readconfigvalues", "v_updatesecret", "v_updateconfig",
			"v_usesecret", "v_useconfig", "v_deletesecret", "v_deleteconfig":
			a.mu.Lock()
			defer a.mu.Unlock()
			kind, id, _ := strings.Cut(object, ":")
			registration, ok := a.registrations[id]
			if !ok || kind != "iori_"+registration.Kind {
				return false, nil
			}
			if relation == "v_readsecretvalue" || relation == "v_readconfigvalues" {
				return a.readValues, nil
			}
			if relation == "v_deletesecret" || relation == "v_deleteconfig" {
				return a.deleteItems && relation == "v_delete"+registration.Kind, nil
			}
			return true, nil
		}
	}
	return a.testAuthorities.Check(ctx, actor, object, relation)
}

func (a *w3VaultAuthority) CheckVaultRegistration(_ context.Context, query service.VaultRegistrationQuery) (service.VaultRegistrationQuery, service.VaultRegistrationState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	registration, ok := a.registrations[query.ItemID]
	if !ok {
		return query, service.VaultPending, nil
	}
	return registration, service.VaultRegistered, nil
}

type w3VaultOwner struct {
	t *testing.T

	mu              sync.Mutex
	grants          []vaultkv.GrantRequest
	pending         map[string]vaultkv.GrantRequest
	tokens          map[string]vaultkv.GrantRequest
	data            map[string]map[string]string
	loseSecretReply bool
	failSubkeys     bool
	denyWriteGrant  bool
	afterRetireCAS  func()
}

var w3VaultPolicyDigest = strings.Repeat("a", 64)

func (o *w3VaultOwner) Issue(_ context.Context, request vaultkv.GrantRequest) (vaultkv.Grant, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	target, actor := request.Target, request.Access.Actor
	base := fmt.Sprintf("%s/%s/%s/%s/%s", fixtureAccount, fixtureProject, fixtureEnvironment, target.Kind, target.ResourceID)
	path := fmt.Sprintf("%s/%d", base, target.Version)
	if target.RetireOperationID != "" {
		path = fmt.Sprintf("%s/retire/%d/%s", base, target.Version, target.RetireOperationID)
	}
	if target.AccountID != fixtureAccount || target.ProjectID != fixtureProject ||
		target.ApplicationID != fixtureApplication || target.EnvironmentID != fixtureEnvironment ||
		request.Path != path || actor.SubjectID != "user:dl01" || actor.ClientID != "dl01" ||
		request.Access.RegistrationSourceVersion.IsZero() || request.AttemptID == "" {
		o.t.Error("grant did not bind the original actor and exact Vault target")
		return vaultkv.Grant{}, access.ErrUnavailable
	}
	jwt := "fixture." + request.AttemptID + ".sig"
	if _, exists := o.pending[jwt]; exists {
		o.t.Error("grant attempt was reused")
		return vaultkv.Grant{}, access.ErrUnavailable
	}
	o.grants = append(o.grants, request)
	if o.denyWriteGrant && request.Purpose == vaultkv.PurposeWrite {
		return vaultkv.Grant{}, vaultkv.ErrPermissionDenied
	}
	o.pending[jwt] = request
	return vaultkv.Grant{Request: request, JWT: jwt,
		Role: "iori-r1-" + w3VaultPolicyDigest, Policy: "iori-p1-" + w3VaultPolicyDigest,
		ExpiresAt: request.Deadline, MaxTokenTTL: vaultkv.MaxTokenTTLSeconds}, nil
}

func (o *w3VaultOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/auth/jwt/login" {
		var input struct{ Role, JWT string }
		if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != "" ||
			json.NewDecoder(r.Body).Decode(&input) != nil || input.Role != "iori-r1-"+w3VaultPolicyDigest {
			o.t.Error("unexpected fixture Vault login request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		grant, ok := o.pending[input.JWT]
		if !ok {
			o.t.Error("login used an unknown grant")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		delete(o.pending, input.JWT)
		token := "token-" + input.JWT
		o.tokens[token] = grant
		fmt.Fprintf(w, `{"auth":{"client_token":%q,"policies":[%q],"token_type":"service","lease_duration":5,"num_uses":1}}`,
			token, "iori-p1-"+w3VaultPolicyDigest)
		return
	}
	token := r.Header.Get("X-Vault-Token")
	grant, ok := o.tokens[token]
	if !ok {
		o.t.Error("Vault operation lacked an unused grant")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	delete(o.tokens, token)

	const metadata = `"version":1,"destroyed":false,"deletion_time":""`
	data, exists := o.data[grant.Path]
	switch {
	case grant.Operation == vaultkv.OperationCASCreate && r.Method == http.MethodPost && r.URL.Path == "/v1/kv/data/"+grant.Path:
		var input struct {
			Options map[string]int
			Data    map[string]string
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || !maps.Equal(input.Options, map[string]int{"cas": 0}) ||
			!w3VaultMarkerMatches(input.Data, grant.MarkerDigest) || (grant.Target.RetireOperationID != "" && len(input.Data) != 1) {
			o.t.Error("Vault write lacked CAS=0 or the marker attested by the grant")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if exists {
			o.t.Error("recovery attempted a second CAS on an occupied path")
			w.WriteHeader(http.StatusConflict)
			return
		}
		o.data[grant.Path] = input.Data
		if grant.Target.RetireOperationID != "" && o.afterRetireCAS != nil {
			afterWrite := o.afterRetireCAS
			o.afterRetireCAS = nil
			afterWrite()
		}
		if grant.Target.Kind == vaultkv.KindSecret && o.loseSecretReply {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				o.t.Errorf("drop fixture write response: %v", err)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = conn.Close()
			return
		}
		fmt.Fprintf(w, `{"data":{%s}}`, metadata)
	case grant.Operation == vaultkv.OperationSubkeysRead && r.Method == http.MethodGet && r.URL.Path == "/v1/kv/subkeys/"+grant.Path:
		recovering := grant.Purpose == vaultkv.PurposeRecover
		if r.Header.Get("X-Vault-Forward") != "" || !exists || (recovering && !w3VaultMarkerMatches(data, grant.MarkerDigest)) {
			o.t.Error("recovery did not prove the reserved marker against the active owner")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if recovering && o.failSubkeys {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		subkeys := make(map[string]any, len(data))
		for key := range data {
			subkeys[key] = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"subkeys": subkeys, "metadata": json.RawMessage("{" + metadata + "}"),
		}})
	case grant.Operation == vaultkv.OperationDataRead && r.Method == http.MethodGet && r.URL.Path == "/v1/kv/data/"+grant.Path:
		if !exists {
			o.t.Error("value read addressed an unwritten fixture version")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"data": data, "metadata": json.RawMessage("{" + metadata + "}"),
		}})
	default:
		o.t.Error("Vault operation exceeded the grant route or method")
		w.WriteHeader(http.StatusForbidden)
	}
}

func w3VaultMarkerMatches(data map[string]string, digest string) bool {
	for key, value := range data {
		if strings.HasPrefix(key, vaultkv.MarkerPrefix) && value == "1" {
			return digest == fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key)))
		}
	}
	return false
}

func (o *w3VaultOwner) snapshot() []vaultkv.GrantRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.grants)
}

func TestW3VaultHTTPS(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("run scripts/test-dl01.sh '^TestW3VaultHTTPS$' to start the isolated PostgreSQL fixture")
	}
	ctx := t.Context()
	cluster := testPool(t, socket, "iori_dl01_admin")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}

	mustExec(t, cluster, `CREATE ROLE iori_vault_http_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_vault_http_runtime`); err != nil {
			t.Errorf("remove Vault HTTP fixture role: %v", err)
		}
	})
	mustExec(t, cluster, `CREATE DATABASE iori_vault_http_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_vault_http_test`); err != nil {
			t.Errorf("remove Vault HTTP fixture database: %v", err)
		}
	})
	admin := testPoolInDB(t, socket, "iori_dl01_admin", "iori_vault_http_test")
	if err := store.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	mustExec(t, cluster, `GRANT iori_runtime TO iori_vault_http_runtime`)
	mustExec(t, admin, `INSERT INTO iori.applications (account_id, project_id, application_id, name, confirmed)
		VALUES ($1,$2,$3,'vault-fixture',true)`, fixtureAccount, fixtureProject, fixtureApplication)
	environmentSource := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	mustExec(t, admin, `INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed, created_at)
		VALUES ($1,$2,$3,$4,'vault-fixture',true,$5)`, fixtureAccount, fixtureProject, fixtureApplication, fixtureEnvironment, environmentSource)

	base := new(testAuthorities)
	authorities := &w3VaultAuthority{testAuthorities: base, registrations: make(map[string]service.VaultRegistrationQuery)}
	repo, err := store.New(testPoolInDB(t, socket, "iori_vault_http_runtime", "iori_vault_http_test"), base)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	preconditions, err := service.NewPreconditionKeys("pre", map[string][]byte{"pre": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(repo, authorities, authorities, testManifest{base}, preconditions,
		service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprints, err := vaultinput.NewKeyRing("vault", map[string][]byte{"vault": bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := service.NewCursorKeys("cursor", map[string][]byte{"cursor": bytes.Repeat([]byte{3}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	owner := &w3VaultOwner{t: t, loseSecretReply: true, failSubkeys: true,
		pending: make(map[string]vaultkv.GrantRequest), tokens: make(map[string]vaultkv.GrantRequest),
		data: make(map[string]map[string]string)}
	ownerHTTP := httptest.NewTLSServer(owner)
	t.Cleanup(ownerHTTP.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ownerHTTP.Certificate())
	client, err := vaultkv.New(vaultkv.Config{
		Endpoint: vaultkv.Endpoint{Origin: ownerHTTP.URL, JWTMount: "jwt", KVMount: "kv"}, RootCAs: roots, Timeout: 3 * time.Second,
	}, owner)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithVaultResources(repo, client, authorities, fingerprints, cursors)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = svc.WithAudit(repo, cursors)
	if err != nil {
		t.Fatal(err)
	}
	request := serveHTTP(t, svc, authorities)
	call := func(method, path, body, key string) httpResult {
		return request(ctx, method, path, body, key, fixtureToken)
	}
	register := func(kind, id string) time.Time {
		t.Helper()
		var source time.Time
		if err := admin.QueryRow(ctx, `SELECT source_at FROM iori.vault_items WHERE item_id = $1`, id).Scan(&source); err != nil {
			t.Fatal(err)
		}
		authorities.mu.Lock()
		defer authorities.mu.Unlock()
		authorities.registrations[id] = service.VaultRegistrationQuery{
			Address: w3VaultAddress, Kind: kind, ItemID: id, SourceVersion: source.UTC().Format(time.RFC3339),
		}
		return source.UTC()
	}
	assertAudit := func(kind, id, requestID string, version int64) {
		t.Helper()
		var count int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori.vault_read_audit WHERE kind = $1 AND item_id = $2
			AND request_id = $3 AND version = $4 AND owner_account_id = $5 AND environment_id = $6
			AND subject_id = 'user:dl01' AND subject_kind = 'user' AND client_id = 'dl01'`,
			kind, id, requestID, version, fixtureAccount, fixtureEnvironment).Scan(&count); err != nil || count != 1 {
			t.Fatalf("durable %s disclosure audit count = %d, error = %v", kind, count, err)
		}
	}
	readMutation := func(result httpResult, outcome string, version int64) (*operation.Operation, *ioriv1.VaultItemMetadata) {
		t.Helper()
		op := new(operation.Operation)
		result.decode(t, op)
		receipt := new(ioriv1.VaultItemMutationReceipt)
		if !op.GetDone() || op.GetId() == "" || op.GetResponse() == nil ||
			op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != outcome ||
			receipt.GetItem().GetVersion() != version || receipt.GetItem().GetAddress().GetEnvironmentId() != fixtureEnvironment {
			t.Fatalf("invalid %s Vault receipt for version %d: %v", outcome, version, op)
		}
		return op, receipt.GetItem()
	}

	const secretValue, changedValue = "synthetic-secret-value-f13f9a", "synthetic-changed-value-605155"
	const configValue, updatedConfig = "synthetic-config-value-b2431d", "synthetic-config-value-35d08b"
	assertValuesAbsent := func() {
		t.Helper()
		for _, value := range []string{secretValue, changedValue, configValue, updatedConfig} {
			var found bool
			if err := admin.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM (SELECT to_jsonb(x)::text AS doc FROM iori.vault_items x
					UNION ALL SELECT to_jsonb(x)::text FROM iori.vault_intents x
					UNION ALL SELECT to_jsonb(x)::text FROM iori.vault_versions x
					UNION ALL SELECT to_jsonb(x)::text FROM iori.vault_read_audit x
					UNION ALL SELECT to_jsonb(x)::text FROM iori.operation_receipts x
					UNION ALL SELECT to_jsonb(x)::text FROM iori.audit_events x) rows
				WHERE strpos(doc, $1) > 0)`, value).Scan(&found); err != nil || found {
				t.Fatalf("Vault value absence from SQL is unproven (found = %t, error = %v)", found, err)
			}
		}
	}
	create := func(path, name, value, key string) httpResult {
		body := fmt.Sprintf(`{"environmentId":%q,"name":%q,"values":{"TOKEN":%q}}`, fixtureEnvironment, name, value)
		return call(http.MethodPost, path, body, key)
	}
	const secretKey = "w3-vault-secret-create"
	createSecret := func(value string) httpResult { return create(w3Secrets, "api-token", value, secretKey) }

	failed := createSecret(secretValue)
	failed.fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	var intentID, secretID string
	if err := admin.QueryRow(ctx, `SELECT operation_id, item_id FROM iori.vault_intents
		WHERE idempotency_key = $1 AND state = 'PENDING'`, secretKey).Scan(&intentID, &secretID); err != nil {
		t.Fatal(err)
	}
	initial := owner.snapshot()
	if len(initial) != 2 || initial[0].Purpose != vaultkv.PurposeWrite || initial[1].Purpose != vaultkv.PurposeRecover ||
		initial[0].Target.ResourceID != secretID || initial[0].Access.IntentID != intentID ||
		initial[0].Access.RPC != ioriv1.SecretService_Create_FullMethodName ||
		initial[0].Target != initial[1].Target || initial[0].MarkerDigest != initial[1].MarkerDigest ||
		initial[0].Access.IntentID != initial[1].Access.IntentID || initial[0].AttemptID == initial[1].AttemptID {
		t.Fatal("creation and recovery did not use distinct grants bound to the same reserved write")
	}
	if !initial[0].Access.RegistrationSourceVersion.Equal(environmentSource) ||
		!initial[1].Access.RegistrationSourceVersion.Equal(environmentSource) {
		t.Fatal("create or recovery grant was not bound to the registered environment source")
	}
	owner.mu.Lock()
	storedValue := owner.data[initial[0].Path]["TOKEN"]
	owner.mu.Unlock()
	if storedValue != secretValue {
		t.Fatal("owner did not persist the value before losing the response")
	}
	for _, content := range []string{intentID, secretID, secretValue} {
		if bytes.Contains(failed.body, []byte(content)) {
			t.Fatal("unresolved write leaked an identifier or value")
		}
	}
	secretPath, operationPath := w3Secrets+"/"+secretID, "/operations/"+intentID
	call(http.MethodGet, operationPath, "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodGet, secretPath, "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	list := new(ioriv1.ListSecretsResponse)
	call(http.MethodGet, w3Secrets+"?environmentId="+fixtureEnvironment, "", "").decode(t, list)
	if len(list.GetSecrets()) != 0 {
		t.Fatal("unresolved secret was discoverable in its environment")
	}
	assertValuesAbsent()

	owner.mu.Lock()
	owner.failSubkeys = false
	owner.mu.Unlock()
	recovered, pending := readMutation(createSecret(secretValue), "created", 1)
	replayed, _ := readMutation(createSecret(secretValue), "created", 1)
	located := new(operation.Operation)
	call(http.MethodGet, operationPath, "", "").decode(t, located)
	createSecret(changedValue).fail(t, http.StatusConflict, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	grants := owner.snapshot()
	if recovered.GetId() != intentID || pending.GetId() != secretID || pending.GetRegistration() != "pending" ||
		!proto.Equal(recovered, replayed) || !proto.Equal(recovered, located) {
		t.Fatal("recovery did not publish the original reservation and stable receipt")
	}
	if len(grants) != 3 || grants[2].Purpose != vaultkv.PurposeRecover || grants[2].Target != initial[0].Target ||
		grants[2].Access.IntentID != intentID || grants[2].MarkerDigest != initial[0].MarkerDigest ||
		!grants[2].Access.RegistrationSourceVersion.Equal(environmentSource) ||
		grants[2].AttemptID == initial[1].AttemptID || grants[2].AttemptID == initial[0].AttemptID {
		t.Fatal("exact recovery did not prove the reserved write once through subkeys")
	}

	secretSource := register("secret", secretID)
	metadata := new(ioriv1.VaultItemMetadata)
	call(http.MethodGet, secretPath, "", "").decode(t, metadata)
	if metadata.GetId() != secretID || metadata.GetRegistration() != "registered" ||
		metadata.GetVersion() != 1 || !slices.Equal(metadata.GetKeys(), []string{"TOKEN"}) {
		t.Fatalf("unexpected registered secret metadata: %v", metadata)
	}
	const readVersion = `{"version":"1"}`
	readSecret := func() httpResult { return call(http.MethodPost, secretPath+":readValue", readVersion, "") }
	readSecret().fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	if len(owner.snapshot()) != 3 {
		t.Fatal("metadata access or denied value read obtained a Vault grant")
	}
	authorities.mu.Lock()
	authorities.readValues = true
	authorities.mu.Unlock()
	disclosed := new(ioriv1.ReadSecretValueResponse)
	read := readSecret()
	readID := read.decode(t, disclosed)
	if read.header.Get("Cache-Control") != "no-store" || !maps.Equal(disclosed.GetValues(), map[string]string{"TOKEN": secretValue}) ||
		!proto.Equal(disclosed.GetSecret(), metadata) {
		t.Fatal("unexpected secret value response, version metadata or cache policy")
	}
	grants = owner.snapshot()
	if len(grants) != 4 || grants[3].Purpose != vaultkv.PurposeRead ||
		grants[3].Access.RPC != ioriv1.SecretService_ReadValue_FullMethodName || grants[3].Target != initial[0].Target ||
		!grants[3].Access.RegistrationSourceVersion.Equal(secretSource) {
		t.Fatal("value disclosure did not use its own exact Vault grant")
	}
	assertAudit("secret", secretID, readID, 1)

	_, cfg := readMutation(create(w3Configs, "runtime-config", configValue, "w3-vault-config-create"), "created", 1)
	configPath := w3Configs + "/" + cfg.GetId()
	configSource := register("config", cfg.GetId())
	if configSource.Equal(environmentSource) {
		t.Fatal("fixture must distinguish environment and config registration sources")
	}
	authorities.mu.Lock()
	authorities.readValues = false
	authorities.mu.Unlock()
	configMetadata := new(ioriv1.GetConfigResponse)
	call(http.MethodGet, configPath+"?includeValues=false", "", "").decode(t, configMetadata)
	if configMetadata.GetConfig().GetRegistration() != "registered" || len(configMetadata.GetValues()) != 0 {
		t.Fatal("config metadata did not exclude values")
	}
	call(http.MethodGet, configPath+"?includeValues=true", "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	if len(owner.snapshot()) != 5 {
		t.Fatal("config metadata access or denied value read obtained a Vault grant")
	}
	patch := fmt.Sprintf(`{"expectedVersion":"1","values":{"TOKEN":%q}}`, updatedConfig)
	readMutation(call(http.MethodPatch, configPath, patch, "w3-vault-config-update"), "updated", 2)
	call(http.MethodPatch, configPath, patch, "w3-vault-config-stale").fail(t, http.StatusConflict, codes.Aborted, "VAULT_VERSION_CONFLICT")
	grants = owner.snapshot()
	if len(grants) != 6 || grants[5].Purpose != vaultkv.PurposeWrite || grants[5].Access.ExpectedVersion != 1 ||
		grants[5].Access.RPC != ioriv1.ConfigService_Update_FullMethodName ||
		grants[5].Target.ResourceID != cfg.GetId() || grants[5].Target.Version != 2 ||
		!grants[4].Access.RegistrationSourceVersion.Equal(environmentSource) ||
		!grants[5].Access.RegistrationSourceVersion.Equal(configSource) {
		t.Fatal("config PATCH did not write one new version at its exact version precondition")
	}
	authorities.mu.Lock()
	authorities.readValues = true
	authorities.mu.Unlock()
	current := new(ioriv1.GetConfigResponse)
	configRead := call(http.MethodGet, configPath+"?includeValues=true", "", "")
	configReadID := configRead.decode(t, current)
	if configRead.header.Get("Cache-Control") != "no-store" || current.GetConfig().GetVersion() != 2 ||
		!maps.Equal(current.GetValues(), map[string]string{"TOKEN": updatedConfig}) {
		t.Fatal("unexpected config value response, version or cache policy")
	}
	assertAudit("config", cfg.GetId(), configReadID, 2)
	assertValuesAbsent()

	const deleteKey = "w3-vault-secret-delete"
	secretDelete := secretPath + "?expectedVersion=1"
	beforeDelete := len(owner.snapshot())
	for _, query := range []string{
		"", "?expected_version=1", "?expectedVersion=01", "?expectedVersion=0", "?expectedVersion=%31",
		"?expectedVersion=9223372036854775808", "?expectedVersion=1&expectedVersion=1", "?expectedVersion=1&includeValues=true",
	} {
		call(http.MethodDelete, secretPath+query, "", deleteKey).fail(t, http.StatusBadRequest, codes.InvalidArgument, "BAD_REQUEST")
	}
	for _, body := range []string{`{"expectedVersion":"1"}`, " "} {
		call(http.MethodDelete, secretDelete, body, deleteKey).fail(t, http.StatusBadRequest, codes.InvalidArgument, "INVALID_BODY")
	}
	call(http.MethodDelete, secretDelete, "", "").fail(t, http.StatusBadRequest, codes.InvalidArgument, "BAD_REQUEST")
	call(http.MethodDelete, secretDelete, "", deleteKey).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	authorities.mu.Lock()
	authorities.deleteItems = true
	authorities.mu.Unlock()
	call(http.MethodDelete, configPath+"?expectedVersion=1", "", "w3-vault-config-delete").
		fail(t, http.StatusConflict, codes.Aborted, "VAULT_VERSION_CONFLICT")
	if len(owner.snapshot()) != beforeDelete {
		t.Fatal("invalid, denied or stale Delete reached Vault")
	}

	owner.mu.Lock()
	owner.failSubkeys = true
	owner.mu.Unlock()
	call(http.MethodDelete, secretDelete, "", deleteKey).fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	var deletionID, retirePath string
	if err := admin.QueryRow(ctx, `SELECT operation_id, path FROM iori.vault_intents
		WHERE idempotency_key = $1 AND action = 'delete' AND state = 'PENDING'`, deleteKey).Scan(&deletionID, &retirePath); err != nil {
		t.Fatal(err)
	}
	firstDelete := owner.snapshot()[beforeDelete:]
	if len(firstDelete) != 2 || firstDelete[0].Purpose != vaultkv.PurposeWrite || firstDelete[1].Purpose != vaultkv.PurposeRecover ||
		firstDelete[0].Access.RPC != ioriv1.SecretService_Delete_FullMethodName || firstDelete[0].Access.IntentID != deletionID ||
		firstDelete[0].Target.RetireOperationID != deletionID || firstDelete[0].Target.Version != 1 ||
		firstDelete[0].Path != retirePath || firstDelete[1].Path != retirePath || firstDelete[0].MarkerDigest != firstDelete[1].MarkerDigest ||
		!firstDelete[0].Access.RegistrationSourceVersion.Equal(secretSource) || firstDelete[0].AttemptID == firstDelete[1].AttemptID {
		t.Fatal("unresolved Delete did not use a durable retire path and independent confirmation grant")
	}
	deleteOperationPath := "/operations/" + deletionID
	call(http.MethodGet, deleteOperationPath, "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodGet, secretPath, "", "").decode(t, new(ioriv1.VaultItemMetadata))
	call(http.MethodPatch, secretPath, patch, "w3-update-pending-delete").fail(t, http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
	call(http.MethodDelete, secretPath+"?expectedVersion=2", "", deleteKey).fail(t, http.StatusConflict, codes.Aborted, "IDEMPOTENCY_CONFLICT")
	if len(owner.snapshot()) != beforeDelete+2 {
		t.Fatal("competing mutation or changed replay reached Vault")
	}

	boundSpec := func(kind, id string) string {
		return strings.Replace(webSpec(8080), `"containerPort":8080`, fmt.Sprintf(`"containerPort":8080,"bindings":[
			{"kind":%q,"envName":"TOKEN","ref":{"id":%q,"version":"1"},"key":"TOKEN"}]`, kind, id), 1)
	}
	replace := func(declaration, key string) httpResult {
		view := new(ioriv1.EnvironmentView)
		call(http.MethodGet, environmentPath, "", "").decode(t, view)
		return call(http.MethodPost, environmentPath+":replaceSpec", replaceBody(declaration, view.GetWritePrecondition()), key)
	}
	replace(boundSpec("secret", secretID), "w3-attach-pending-delete").
		fail(t, http.StatusBadRequest, codes.FailedPrecondition, "REFERENCE_UNAVAILABLE_TO_TARGET")
	owner.mu.Lock()
	owner.failSubkeys = false
	owner.mu.Unlock()
	beforeRecovery := len(owner.snapshot())
	deleted := call(http.MethodDelete, secretDelete, "", deleteKey)
	deleteReceipt, deletedItem := readMutation(deleted, "deleted", 1)
	deleteReplay, _ := readMutation(call(http.MethodDelete, secretDelete, "", deleteKey), "deleted", 1)
	deleteRead := new(operation.Operation)
	call(http.MethodGet, deleteOperationPath, "", "").decode(t, deleteRead)
	if deleteReceipt.GetId() != deletionID || deletedItem.GetId() != secretID || deletedItem.GetDeletedAt() == nil ||
		deleted.header.Get("Cache-Control") != "no-store" || !proto.Equal(deleteReceipt, deleteReplay) || !proto.Equal(deleteReceipt, deleteRead) {
		t.Fatal("Delete recovery and Operation.Get did not return the original tombstone receipt")
	}
	deleteRecovery := owner.snapshot()[beforeRecovery:]
	if len(deleteRecovery) != 1 || deleteRecovery[0].Purpose != vaultkv.PurposeRecover || deleteRecovery[0].Path != retirePath ||
		deleteRecovery[0].MarkerDigest != firstDelete[0].MarkerDigest || deleteRecovery[0].AttemptID == firstDelete[1].AttemptID {
		t.Fatal("exact Delete replay did not recover the marker with one fresh subkeys grant")
	}
	owner.mu.Lock()
	retained := owner.data[initial[0].Path]["TOKEN"] == secretValue && len(owner.data[retirePath]) == 1
	owner.mu.Unlock()
	if !retained {
		t.Fatal("Delete changed the original Vault version or its retire marker included values")
	}
	call(http.MethodGet, secretPath, "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	readSecret().fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodDelete, secretDelete, "", "w3-new-delete-after-tombstone").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodPost, deleteOperationPath+":cancel", "", "").fail(t, http.StatusBadRequest, codes.FailedPrecondition, "OPERATION_TERMINAL")
	authorities.mu.Lock()
	authorities.deleteItems = false
	authorities.mu.Unlock()
	call(http.MethodDelete, secretDelete, "", deleteKey).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	call(http.MethodGet, deleteOperationPath, "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	authorities.mu.Lock()
	authorities.deleteItems = true
	authorities.mu.Unlock()
	if len(owner.snapshot()) != beforeRecovery+1 {
		t.Fatal("tombstone access or revoked replay reached Vault")
	}

	beforeConfigDelete := len(owner.snapshot())
	configDeletePath := configPath + "?expectedVersion=2"
	const configDeleteKey = "w3-vault-config-delete"
	owner.mu.Lock()
	owner.afterRetireCAS = func() {
		authorities.mu.Lock()
		defer authorities.mu.Unlock()
		authorities.deleteItems = false
	}
	owner.mu.Unlock()
	call(http.MethodDelete, configDeletePath, "", configDeleteKey).fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	var pendingConfigDelete int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori.vault_intents
		WHERE item_id = $1 AND action = 'delete' AND state = 'PENDING'`, cfg.GetId()).Scan(&pendingConfigDelete); err != nil || pendingConfigDelete != 1 {
		t.Fatalf("revocation during Vault write must leave one pending intent: %d (%v)", pendingConfigDelete, err)
	}
	authorities.mu.Lock()
	authorities.deleteItems = true
	authorities.mu.Unlock()
	_, deletedConfig := readMutation(call(http.MethodDelete, configDeletePath, "", configDeleteKey), "deleted", 2)
	configDelete := owner.snapshot()[beforeConfigDelete:]
	if deletedConfig.GetId() != cfg.GetId() || deletedConfig.GetDeletedAt() == nil || len(configDelete) != 2 ||
		configDelete[0].Purpose != vaultkv.PurposeWrite || configDelete[0].Access.RPC != ioriv1.ConfigService_Delete_FullMethodName ||
		configDelete[0].Access.ExpectedVersion != 2 || configDelete[0].Target.RetireOperationID == "" ||
		!configDelete[0].Access.RegistrationSourceVersion.Equal(configSource) || configDelete[1].Purpose != vaultkv.PurposeRecover ||
		configDelete[1].Target != configDelete[0].Target || configDelete[1].Path != configDelete[0].Path {
		t.Fatal("Config Delete did not apply its exact version and authority")
	}
	call(http.MethodGet, configPath+"?includeValues=true", "", "").fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")

	_, held := readMutation(create(w3Configs, "held-config", configValue, "w3-held-config-create"), "created", 1)
	register("config", held.GetId())
	heldPath := w3Configs + "/" + held.GetId()
	declaration := new(operation.Operation)
	replace(boundSpec("config", held.GetId()), "w3-attach-held-config").decode(t, declaration)
	assertReceipt(t, declaration, "saved", 1)
	readMutation(call(http.MethodPatch, heldPath, patch, "w3-update-with-old-binding"), "updated", 2)
	heldDelete := func() {
		t.Helper()
		before := len(owner.snapshot())
		call(http.MethodDelete, heldPath+"?expectedVersion=2", "", "w3-held-config-delete").
			fail(t, http.StatusBadRequest, codes.FailedPrecondition, "VAULT_ITEM_IN_USE")
		if len(owner.snapshot()) != before {
			t.Fatal("Delete issued a Vault grant for a held object")
		}
	}
	heldDelete()
	replace(webSpec(8080), "w3-unbind-config").decode(t, declaration)
	assertReceipt(t, declaration, "saved", 2)
	heldDelete()
	var deleteCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM iori.vault_intents WHERE action = 'delete'`).Scan(&deleteCount); err != nil || deleteCount != 2 {
		t.Fatalf("Delete intent count = %d, want the two completed deletions (%v)", deleteCount, err)
	}
	assertValuesAbsent()

	beforeDeny := len(owner.snapshot())
	owner.mu.Lock()
	owner.denyWriteGrant = true
	owner.mu.Unlock()
	create(w3Secrets, "denied-token", secretValue, "w3-vault-denied-create").
		fail(t, http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
	grants = owner.snapshot()
	if len(grants) != beforeDeny+1 || grants[beforeDeny].Purpose != vaultkv.PurposeWrite {
		t.Fatal("explicit grant denial triggered a recovery attempt")
	}
	t.Run("close_pending_intent_and_read_audit", func(t *testing.T) {
		var intentID string
		if err := admin.QueryRow(ctx, `SELECT operation_id FROM iori.vault_intents
			WHERE idempotency_key = 'w3-vault-denied-create' AND state = 'PENDING'`).Scan(&intentID); err != nil {
			t.Fatal(err)
		}
		authorities.mu.Lock()
		authorities.maintenance = true
		authorities.mu.Unlock()
		defer func() {
			authorities.mu.Lock()
			authorities.maintenance = false
			authorities.mu.Unlock()
		}()
		const operatorURI = "spiffe://fixture.iori/operators/maintenance"
		contour, err := maintenancehttp.NewContour([]maintenancehttp.Binding{{
			CallerURI: operatorURI, SubjectID: "user:dl01", ClientID: "dl01",
		}})
		if err != nil {
			t.Fatal(err)
		}
		maintenance, err := service.NewVaultMaintenance(repo, authorities, authorities, contour, fingerprints)
		if err != nil {
			t.Fatal(err)
		}
		handler, err := contour.Handler(maintenance)
		if err != nil {
			t.Fatal(err)
		}
		server, roots, clientCert := serveD6MTLSOwner(t, "spiffe://fixture.iori/services/maintenance", operatorURI, handler.ServeHTTP)
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS12,
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		callClose := func(ticket string) httpResult {
			payload := fmt.Sprintf(`{"environmentId":%q,"intentId":%q,"reason":"incident_stop","ticketId":%q}`, fixtureEnvironment, intentID, ticket)
			return callHTTP(t.Context(), client, server.URL, http.MethodPost, maintenancehttp.ClosePath, payload, "w3-vault-maintenance-close", fixtureToken)
		}
		if got := call(http.MethodPost, maintenancehttp.ClosePath, "{}", "w3-vault-maintenance-close"); got.status != http.StatusNotFound {
			t.Fatalf("public API exposed the maintenance path: %d", got.status)
		}
		closed := new(operation.Operation)
		closeRequestID := callClose("INC-243").decode(t, closed)
		var receipt ioriv1.VaultIntentCloseReceipt
		if !closed.GetDone() || closed.GetResponse().UnmarshalTo(&receipt) != nil || receipt.GetIntentId() != intentID {
			t.Fatalf("invalid close receipt: %v", closed)
		}
		replayed := new(operation.Operation)
		replayRequestID := callClose("INC-243").decode(t, replayed)
		if replayRequestID == closeRequestID || !proto.Equal(closed, replayed) {
			t.Fatalf("changed close receipt on replay: %v", replayed)
		}
		callClose("INC-244").fail(t, http.StatusConflict, codes.Aborted, "IDEMPOTENCY_CONFLICT")
		t.Run("admin_cli_replay", func(t *testing.T) {
			binary := os.Getenv("IORI_ADMIN_BIN")
			if binary == "" {
				t.Skip("set IORI_ADMIN_BIN to the built operator CLI")
			}
			dir, err := os.MkdirTemp("/tmp", "iori-d5-admin-test.")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			write := func(name string, content []byte) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, content, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			key, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			ca := write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			cert := write("operator.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}))
			private := write("operator.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
			token := write("access-token", []byte(fixtureToken+"\n"))
			command := exec.CommandContext(t.Context(), binary, "vault-intent", "close",
				"--env", fixtureEnvironment, "--intent", intentID, "--reason", "incident_stop", "--ticket", "INC-243",
				"--idempotency-key", "w3-vault-maintenance-close", "--api-url", server.URL,
				"--peer-uri", "spiffe://fixture.iori/services/maintenance", "--ca-file", ca,
				"--client-cert-file", cert, "--client-key-file", private, "--token-file", token)
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("operator CLI exact replay: %v (%s)", err, output)
			}
			var cliReceipt operation.Operation
			if err := protojson.Unmarshal(output, &cliReceipt); err != nil || !proto.Equal(closed, &cliReceipt) {
				t.Fatalf("operator CLI changed the receipt: %v (%v)", &cliReceipt, err)
			}
		})
		var audit ioriv1.ListAuditEventsResponse
		call(http.MethodGet, "/iori/v1/environments/"+fixtureEnvironment+"/auditEvents", "", "").decode(t, &audit)
		eventCount := 0
		for _, event := range audit.GetAuditEvents() {
			if event.GetAction() == "CloseVaultIntent" {
				eventCount++
				if event.GetEventId() != receipt.GetAuditId() || event.GetOperationId() != closed.GetId() ||
					event.GetRequestId() != closeRequestID || event.GetOutcome() != "closed" {
					t.Fatalf("unexpected persisted maintenance audit: %v", event)
				}
			}
		}
		if eventCount != 1 || len(owner.snapshot()) != len(grants) {
			t.Fatal("closure and replay must save one audit event without contacting Vault")
		}
	})
	t.Run("cli", func(t *testing.T) {
		testW3VaultCLIHTTPS(t, svc, authorities, owner, admin)
	})
}
