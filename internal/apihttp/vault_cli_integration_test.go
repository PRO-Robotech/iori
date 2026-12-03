// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type w3VaultCLIAuthority struct {
	*w3VaultAuthority
	verifier *ioricred.Verifier
}

func (a w3VaultCLIAuthority) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	verified, err := a.verifier.Verify(bearer)
	if err != nil || verified.Credential.SubjectID != "user:dl01" || verified.Credential.ClientID != "dl01" || verified.ACR != "2" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: verified.Credential.SubjectID, ClientID: verified.Credential.ClientID,
		ExpiresAt: verified.ExpiresAt, Level: 2}, nil
}

func testW3VaultCLIHTTPS(t *testing.T, svc *service.Service, authorities *w3VaultAuthority, owner *w3VaultOwner, admin *pgxpool.Pool) {
	t.Helper()
	binary := os.Getenv("IORI_CLI_BIN")
	if binary == "" {
		t.Skip("set IORI_CLI_BIN to the absolute path of the compiled Iori CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("IORI_CLI_BIN must be absolute")
	}
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	profileDir := filepath.Join(directory, "iori", "profiles")
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	const issuer, audience, keyID = "https://kaname.invalid", "iori-fixture", "fixture-ed25519"
	publicKey := filepath.Join(profileDir, "kaname.pem")
	write(publicKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	trust := ioricred.Config{Issuer: issuer, Audience: audience, PortalClientID: "dl01",
		Keys: []ioricred.KeyConfig{{ID: keyID, Algorithm: "EdDSA", PEMFile: publicKey}}}
	verifier, err := ioricred.New(trust)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": []string{audience}, "sub": "dl01", "jti": "cli-vault-fixture",
		"iat": now - 5, "nbf": now - 5, "exp": now + 180,
		"kaname_principal_type": "user", "kaname_principal_id": "dl01", "client_id": "dl01", "acr": "2", "auth_time": now - 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	signed := encode(fmt.Appendf(nil, `{"typ":"at+jwt","alg":"EdDSA","kid":%q}`, keyID)) + "." + encode(claims)
	token := signed + "." + encode(ed25519.Sign(private, []byte(signed)))
	tokenPath := filepath.Join(directory, "token")
	write(tokenPath, []byte(token))
	handler, err := apihttp.New(svc, w3VaultCLIAuthority{authorities, verifier}, true)
	if err != nil {
		t.Fatal(err)
	}
	type request struct{ method, path, key string }
	var history struct {
		sync.Mutex
		calls []request
	}
	publicAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		history.Lock()
		history.calls = append(history.calls, request{r.Method, r.URL.RequestURI(), r.Header.Get("Idempotency-Key")})
		first := len(history.calls) == 1
		history.Unlock()
		if !first || r.Method != http.MethodPost || r.URL.Path != w3Secrets {
			handler.ServeHTTP(w, r)
			return
		}
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, r)
		if reply.Code != http.StatusOK {
			t.Errorf("initial CLI create did not commit before simulating response loss: HTTP %d", reply.Code)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error("could not drop the committed create response")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(publicAPI.Close)
	write(filepath.Join(profileDir, "api.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publicAPI.Certificate().Raw}))
	profile := fmt.Appendf(nil, `{"apiUrl":%q,"caFile":"api.pem","issuer":%q,"audience":%q,"portalClientId":"dl01",`+
		`"keys":[{"id":%q,"algorithm":"EdDSA","pemFile":"kaname.pem"}]}`, publicAPI.URL, issuer, audience, keyID)
	write(filepath.Join(profileDir, "fixture.json"), profile)
	owner.mu.Lock()
	owner.denyWriteGrant, owner.loseSecretReply = false, false
	owner.mu.Unlock()
	before := len(owner.snapshot())

	const value = "synthetic-cli-value-only-in-vault-56dbd7"
	valuePath := filepath.Join(directory, "input.json")
	write(valuePath, fmt.Appendf(nil, `{"TOKEN":%q}`, value))
	intentPath := filepath.Join(directory, "create.json")
	deletePath := filepath.Join(directory, "delete.json")
	outputPath := filepath.Join(directory, "output.json")
	assertProtected := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		info, statErr := os.Lstat(path)
		if err != nil || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("expected the protected file %s", filepath.Base(path))
		}
		return raw
	}
	assertPrivate := func(raw []byte) {
		t.Helper()
		if bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, []byte(token)) {
			t.Fatal("CLI emitted a Vault value or credential outside the protected values file")
		}
	}
	invoke := func(expected int, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, binary, args...)
		command.Dir = directory
		command.Env = []string{"XDG_CONFIG_HOME=" + directory, "XDG_STATE_HOME=" + directory,
			"IORI_PROFILE=fixture", "IORI_TOKEN_FILE=" + tokenPath}
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		assertPrivate(stdout.Bytes())
		assertPrivate(stderr.Bytes())
		if command.ProcessState == nil || command.ProcessState.ExitCode() != expected {
			t.Fatalf("CLI %v expected exit %d: %v, stderr %s", args, expected, err, &stderr)
		}
		if expected != 0 && stdout.Len() != 0 {
			t.Fatal("CLI issued a result for a failed request")
		}
		return stdout.Bytes()
	}
	readIntent := func(path string) cliintent.Record {
		t.Helper()
		raw := assertProtected(path)
		assertPrivate(raw)
		var record cliintent.Record
		if json.Unmarshal(raw, &record) != nil || record.IdempotencyKey == "" || record.BodyHMAC == "" || record.RecordHMAC == "" {
			t.Fatal("CLI did not save a protected replayable intent")
		}
		return record
	}
	readReceipt := func(raw []byte, result, registration string) (*operation.Operation, *ioriv1.VaultItemMetadata) {
		t.Helper()
		var envelope struct{ Operation json.RawMessage }
		op, receipt := new(operation.Operation), new(ioriv1.VaultItemMutationReceipt)
		if json.Unmarshal(raw, &envelope) != nil || protojson.Unmarshal(envelope.Operation, op) != nil || !op.GetDone() ||
			op.GetId() == "" || op.GetResponse() == nil || op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetResult() != result {
			t.Fatal("invalid CLI Vault receipt")
		}
		item := receipt.GetItem()
		if item.GetKind() != "secret" || item.GetVersion() != 1 || item.GetRegistration() != registration ||
			item.GetAddress().GetEnvironmentId() != fixtureEnvironment || !slices.Equal(item.GetKeys(), []string{"TOKEN"}) {
			t.Fatal("CLI receipt metadata did not identify the original Secret version")
		}
		return op, item
	}

	invoke(10, "secret", "create", "--env", fixtureEnvironment, "--name", "cli-recovery", "--values-file", valuePath, "--intent-file", intentPath)
	unknown := readIntent(intentPath)
	if unknown.Receipt != nil {
		t.Fatal("CLI recorded a receipt after the committed HTTP reply was lost")
	}
	var committedID, itemID string
	if err := admin.QueryRow(t.Context(), `SELECT operation_id, item_id FROM iori.vault_intents
		WHERE idempotency_key = $1 AND state = 'COMMITTED'`, unknown.IdempotencyKey).Scan(&committedID, &itemID); err != nil {
		t.Fatal("first call did not durably commit the lost receipt", err)
	}
	resumed, created := readReceipt(invoke(0, "resume", "--intent-file", intentPath), "created", "pending")
	if resumed.GetId() != committedID || created.GetId() != itemID || len(owner.snapshot()) != before+1 {
		t.Fatal("unknown resume did not replay the committed receipt without another Vault grant")
	}
	if known := readIntent(intentPath); known.Receipt == nil || known.Receipt.OperationID != committedID || known.IdempotencyKey != unknown.IdempotencyKey {
		t.Fatal("unknown resume did not persist the original receipt and idempotency key")
	}
	if err := os.Remove(valuePath); err != nil {
		t.Fatal(err)
	}
	known, _ := readReceipt(invoke(0, "resume", "--intent-file", intentPath), "created", "pending")
	if known.GetId() != committedID {
		t.Fatal("known resume returned a different operation after the input was removed")
	}
	history.Lock()
	first := slices.Clone(history.calls)
	history.Unlock()
	if !slices.Equal(first, []request{{http.MethodPost, w3Secrets, unknown.IdempotencyKey},
		{http.MethodPost, w3Secrets, unknown.IdempotencyKey}, {http.MethodGet, "/operations/" + committedID, ""}}) {
		t.Fatal("unknown and known resume did not use the original POST and exact operation GET")
	}

	var source time.Time
	if err := admin.QueryRow(t.Context(), `SELECT source_at FROM iori.vault_items WHERE item_id = $1`, itemID).Scan(&source); err != nil {
		t.Fatal(err)
	}
	authorities.mu.Lock()
	authorities.registrations[itemID] = service.VaultRegistrationQuery{
		Address: w3VaultAddress, Kind: "secret", ItemID: itemID, SourceVersion: source.UTC().Format(time.RFC3339),
	}
	authorities.readValues = false
	authorities.deleteItems = true
	authorities.mu.Unlock()
	metadata := new(ioriv1.VaultItemMetadata)
	if protojson.Unmarshal(invoke(0, "secret", "get", "--secret", itemID), metadata) != nil || metadata.GetId() != itemID ||
		metadata.GetRegistration() != "registered" || metadata.GetVersion() != 1 {
		t.Fatal("metadata get did not read the registered object")
	}
	read := []string{"secret", "read", "--secret", itemID, "--version", "1", "--out-file", outputPath}
	invoke(5, read...)
	if _, err := os.Lstat(outputPath); !errors.Is(err, os.ErrNotExist) || len(owner.snapshot()) != before+1 {
		t.Fatal("denied disclosure obtained a grant or left an output file")
	}
	authorities.mu.Lock()
	authorities.readValues = true
	authorities.mu.Unlock()
	result := new(ioriv1.ReadSecretValueResponse)
	if protojson.Unmarshal(invoke(0, read...), result) != nil || len(result.GetValues()) != 0 || result.GetSecret().GetId() != itemID ||
		result.GetSecret().GetVersion() != 1 {
		t.Fatal("value disclosure stdout did not contain only metadata of the exact version")
	}
	var disclosed map[string]string
	if json.Unmarshal(assertProtected(outputPath), &disclosed) != nil || !maps.Equal(disclosed, map[string]string{"TOKEN": value}) {
		t.Fatal("Vault value did not reach the protected output file")
	}
	var audits int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori.vault_read_audit
		WHERE item_id = $1 AND version = 1 AND subject_id = 'user:dl01' AND client_id = 'dl01'`, itemID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("durable CLI disclosure audit count = %d, error = %v", audits, err)
	}
	deleted, tombstone := readReceipt(invoke(0, "secret", "delete", "--secret", itemID, "--expected-version", "1", "--intent-file", deletePath), "deleted", "registered")
	deleteIntent := readIntent(deletePath)
	if tombstone.GetId() != itemID || tombstone.GetDeletedAt() == nil || deleteIntent.Receipt == nil || deleteIntent.Receipt.OperationID != deleted.GetId() {
		t.Fatal("CLI did not retain the exact deletion receipt")
	}
	invoke(5, "secret", "get", "--secret", itemID)
	grants := owner.snapshot()[before:]
	if len(grants) != 3 || grants[0].Purpose != vaultkv.PurposeWrite || grants[1].Purpose != vaultkv.PurposeRead ||
		grants[1].Target.ResourceID != itemID || grants[1].Target.Version != 1 || grants[2].Purpose != vaultkv.PurposeWrite ||
		grants[2].Target.ResourceID != itemID || grants[2].Access.ExpectedVersion != 1 || grants[2].Target.RetireOperationID != deleted.GetId() {
		t.Fatal("CLI lifecycle did not use the exact managed Vault routes for create, read and delete")
	}
}
