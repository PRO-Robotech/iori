// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/registrationrecovery"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestEnvironmentDeletionCLI(t *testing.T) {
	const env = "env/" + reservationEnv
	deleteArgs := []string{"delete", env, "--app", "app/" + reservationApp, "--if-revision", "0", "--confirm", env}
	const deletePath = "/iori/v1/environments/" + reservationEnv + "?applicationId=" + reservationApp + "&expectedRevision=0"
	operation := ids.NewID("ior")
	var attempts atomic.Int32
	configureVaultWriteCLI(t, protectedFixtureDir(t), func(w http.ResponseWriter, r *http.Request) {
		const instant = "2026-12-20T00:00:00Z"
		reply := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":"fixture-user",`+
			`"principalType":"user","principalId":"fixture-user","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt",`+
			`"committedAt":%q,"result":"discarded","environment":{"accountId":"account","projectId":%q,"applicationId":%q,"environmentId":%q}}}`,
			operation, instant, instant, instant, reservationProject, reservationApp, reservationEnv)
		if r.URL.RequestURI() == "/operations/"+operation && r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, reply)
			return
		}
		if r.Method != http.MethodDelete || r.URL.RequestURI() != deletePath || r.ContentLength != 0 ||
			len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Header.Get("Idempotency-Key")) < 16 ||
			r.Header.Get("X-Iori-Vault-Authorization") != "" || r.Header.Get("X-Iori-Registration-Authorization") != "" {
			t.Error("unexpected deletion request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch attempts.Add(1) {
		case 1:
			// A successful HTTP status with a receipt for a different ID
			// cannot establish the outcome for the requested reservation.
			reply = strings.ReplaceAll(reply, reservationEnv, "ien-0123456789abcdefh")
		case 3:
			w.WriteHeader(http.StatusConflict)
			reply = `{"code":10,"message":"server free text","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",` +
				`"domain":"iori.kacho.cloud","reason":"ENVIRONMENT_NOT_DRAFT","metadata":{"nextAction":"reread_target","retryable":"false"}}]}`
		}
		_, _ = fmt.Fprint(w, reply)
	})

	assertCommand := func(code int, args ...string) (string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(t.Context(), args, &stdout, &stderr); got != code {
			t.Fatalf("exit = %d, want %d, stdout = %s, stderr = %s", got, code, &stdout, &stderr)
		}
		return stdout.String(), stderr.String()
	}
	for _, args := range [][]string{
		deleteArgs[:len(deleteArgs)-2],
		{"delete", env, "--app", reservationApp, "--if-revision", "-1", "--confirm", env},
		{"delete", "app/" + reservationApp, "--app", reservationApp, "--if-revision", "0", "--confirm", env},
	} {
		assertCommand(2, args...)
	}
	if attempts.Load() != 0 {
		t.Fatal("invalid delete command made a request")
	}
	out, diagnostic := assertCommand(10, deleteArgs...)
	if out != "" || !strings.Contains(diagnostic, "same application and environment IDs") {
		t.Fatal("unverified deletion result lacked an exact retry instruction")
	}
	out, diagnostic = assertCommand(0, deleteArgs...)
	if !strings.Contains(out, env+" deleted") || !strings.Contains(out, operation) || diagnostic != "" {
		t.Fatalf("verified deletion was not reported: %q / %q", out, diagnostic)
	}
	out, diagnostic = assertCommand(6, append(slices.Clone(deleteArgs), "-o", "json")...)
	if out != "" || !strings.Contains(diagnostic, "ENVIRONMENT_NOT_DRAFT") || strings.Contains(diagnostic, "server free text") {
		t.Fatalf("unsafe conflict output: %q / %q", out, diagnostic)
	}
	out, diagnostic = assertCommand(0, "operation", "get", "--id", operation, "-o", "table")
	if !strings.Contains(out, "delete_environment_reservation") || !strings.Contains(out, env) || diagnostic != "" {
		t.Fatalf("operation get could not display the deletion: %q / %q", out, diagnostic)
	}
	var help, stderr bytes.Buffer
	if code := showHelp([]string{"delete"}, attachedConsoleHelp, &help, &stderr); code != 0 ||
		!strings.Contains(help.String(), "delete env/ENV_ID") || !strings.Contains(help.String(), "--if-revision 0") ||
		!strings.Contains(help.String(), "first environment") || !strings.Contains(help.String(), "PostgreSQL") {
		t.Fatalf("console help did not show deletion: %q / %q", help.String(), stderr.String())
	}
}

func TestStoppedEnvironmentDeletionCLIRecoversBothReplies(t *testing.T) {
	const (
		subject            = "fixture-user"
		account            = "fixture-account"
		primaryClient      = "fixture-cli"
		registrationClient = "registration-cli"
		environmentPath    = "/iori/v1/environments/" + reservationEnv
		kanamePath         = "/iam/v1/childRegistrations/iori/environments/" + reservationEnv + ":withdraw"
		permit             = "fixture.intent.proof"
		withdrawalReceipt  = "fixture.receipt.proof"
		instant            = "2026-12-20T00:00:00Z"
		name               = "delete-and-recreate"
		recreated          = "ien-00000000000000009"
	)
	dir := protectedFixtureDir(t)
	t.Chdir(dir)
	console := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("IORI_PROFILE", "default")
	if _, present := os.LookupEnv("IORI_TOKEN_FILE"); present {
		t.Setenv("IORI_TOKEN_FILE", "")
		if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opID := ids.NewID("ior")
	firstReservation, secondReservation := ids.NewID("ior"), ids.NewID("ior")
	var prepare, complete, reads, withdrawals, reservations atomic.Int32
	var dependencies atomic.Bool
	coords := fmt.Sprintf(`{"accountId":%q,"projectId":%q,"applicationId":%q,"environmentId":%q}`,
		account, reservationProject, reservationApp, reservationEnv)
	done := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":%q,"principalType":"user","principalId":%q,`+
		`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt","committedAt":%q,"result":"retired","revision":"2","environment":%s}}`,
		opID, instant, instant, subject, subject, instant, coords)
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(2 * time.Minute)
	var primaryBearer, registrationBearer string
	kaname := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != http.MethodPost || r.URL.RequestURI() != kanamePath ||
			r.Header.Get("Authorization") != "Bearer "+registrationBearer || r.Header.Get("Origin") != "https://"+r.Host ||
			json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 ||
			body["projectId"] != reservationProject || body["permit"] != permit {
			t.Error("Kaname withdrawal changed its credential, route or prepared scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if withdrawals.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"operationId":%q,"receipt":%q}`, opID, withdrawalReceipt)
	}))
	t.Cleanup(kaname.Close)
	issuer := "https://" + kaname.Listener.Addr().String()
	registrationBearer = signRegistrationFixture(t, private, issuer, subject, registrationClient, "2", issuer,
		now.Add(-time.Second), expiry, account)
	kaname.StartTLS()

	iori := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+primaryBearer {
			t.Error("Iori request used the registration credential")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.RequestURI() == "/operations/"+opID {
			reads.Add(1)
			fmt.Fprint(w, done)
			return
		}
		var body map[string]string
		if r.Method == http.MethodPost && r.URL.Path == "/iori/v1/environments" {
			if r.Header.Get("Idempotency-Key") == "" || json.NewDecoder(r.Body).Decode(&body) != nil ||
				body["applicationId"] != reservationApp || body["name"] != name ||
				!registrationrecovery.ValidProfile(body["recoveryProfile"]) {
				t.Error("admin did not reserve the named environment in the same application")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			id, operation := reservationEnv, firstReservation
			if reservations.Add(1) > 1 {
				if complete.Load() != 1 {
					t.Error("admin released the name before confirmed withdrawal")
					w.WriteHeader(http.StatusConflict)
					return
				}
				id, operation = recreated, secondReservation
			}
			receipt := reservationOperation("env", operation, reservationProject, reservationApp, subject)
			receipt = strings.ReplaceAll(receipt, reservationEnv, id)
			receipt = strings.ReplaceAll(receipt, `"accountId":"account"`, `"accountId":"fixture-account"`)
			receipt = strings.Replace(receipt, `,"environment":`, fmt.Sprintf(`,"recoveryProfile":%q,"environment":`, body["recoveryProfile"]), 1)
			fmt.Fprint(w, receipt)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") == "" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || body["applicationId"] != reservationApp || body["expectedRevision"] != "2" {
			t.Error("Iori request changed the application, revision or mutation envelope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.RequestURI() {
		case environmentPath + ":prepareDeletion":
			if dependencies.Load() {
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"code":10,"message":"internal dependency details","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
					`"domain":"iori.kacho.cloud","reason":"ENVIRONMENT_HAS_DEPENDENCIES","metadata":{"nextAction":"retain_environment","retryable":"false"}}]}`)
				return
			}
			prepare.Add(1)
			if complete.Load() > 0 {
				fmt.Fprintf(w, `{"environment":%s,"revision":"2","operationId":%q,"completed":true}`, coords, opID)
				return
			}
			fmt.Fprintf(w, `{"environment":%s,"revision":"2","operationId":%q,"withdrawalPermit":%q}`, coords, opID, permit)
		case environmentPath + ":completeDeletion":
			if body["withdrawalReceipt"] != withdrawalReceipt || withdrawals.Load() != 2 || complete.Add(1) != 1 {
				t.Error("Iori completion preceded the exact Kaname withdrawal or repeated a committed completion")
			}
			panic(http.ErrAbortHandler)
		default:
			t.Error("unexpected Iori withdrawal route")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(iori.Close)
	api := "https://" + iori.Listener.Addr().String()
	primaryBearer = signRegistrationFixture(t, private, issuer, subject, primaryClient, "2", api,
		now.Add(-time.Second), expiry, account)
	iori.StartTLS()

	paths := filepath.Join(dir, "iori", "profiles")
	if err := os.MkdirAll(paths, 0700); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(paths, "kaname.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: iori.Certificate().Raw})
	ca = append(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kaname.Certificate().Raw})...)
	writeFixture(t, filepath.Join(paths, "ca.pem"), ca)
	cfg := profile{APIURL: api, PortalURL: "https://iori-login.invalid", CAFile: "ca.pem", Issuer: issuer, Audience: api,
		PortalClientID: primaryClient, Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: "kaname.pem"}},
		Registration: &registrationProfile{PortalURL: "https://iori-registration.invalid", PortalClientID: registrationClient}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(paths, "default.json"), raw)
	writeLogin := func(path string, pathErr error, portal, client, token string) {
		t.Helper()
		if pathErr != nil {
			t.Fatal(pathErr)
		}
		raw, err := json.Marshal(storedCredential{APIOrigin: api, PortalOrigin: portal, AccessToken: token,
			SubjectID: "user:" + subject, ClientID: client, ExpiresAt: expiry})
		if err != nil || trustedfile.WritePrivate(path, raw) != nil {
			t.Fatal("cannot save test browser credential")
		}
	}
	path, err := credentialPath("default")
	writeLogin(path, err, cfg.PortalURL, primaryClient, primaryBearer)

	reserve := func(intent, environment, operation string) {
		t.Helper()
		var out, diag bytes.Buffer
		args := []string{"env", "create", "--app", "app/" + reservationApp, "--name", name, "--reserve-only", "--intent-file", intent}
		if code := runAttachedAdminCommand(console, args, &out, &diag); code != 0 ||
			!strings.Contains(out.String(), environment) || !strings.Contains(out.String(), operation) {
			t.Fatalf("admin returned %d for reserve: %s", code, &diag)
		}
	}
	reserve("first.intent.json", reservationEnv, firstReservation)

	const env = "env/" + reservationEnv
	args := []string{"delete", env, "--app", reservationApp, "--if-revision", "2", "--confirm", env}
	invoke := func(want int) (string, string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := runAttachedAdminCommand(console, args, &out, &diag); got != want {
			t.Fatalf("exit %d, want %d: %s", got, want, diag.String())
		}
		for _, sensitive := range []string{primaryBearer, registrationBearer, permit, withdrawalReceipt} {
			if strings.Contains(out.String(), sensitive) || strings.Contains(diag.String(), sensitive) {
				t.Fatal("CLI exposed a credential or withdrawal proof")
			}
		}
		return out.String(), diag.String()
	}
	if out, diag := invoke(3); out != "" || !strings.Contains(diag, "auth login --registration --acr 2") || prepare.Load() != 0 {
		t.Fatal("missing registration login prepared a deletion")
	}
	path, err = registrationCredentialPath("default")
	writeLogin(path, err, cfg.Registration.PortalURL, registrationClient, registrationBearer)
	dependencies.Store(true)
	if out, diag := invoke(6); out != "" || !strings.Contains(diag, "ENVIRONMENT_HAS_DEPENDENCIES") ||
		!strings.Contains(diag, "describe "+env) || !strings.Contains(diag, "Keep this environment") ||
		strings.Contains(diag, "Stop the exact") || strings.Contains(diag, "internal dependency details") ||
		withdrawals.Load() != 0 || complete.Load() != 0 {
		t.Fatalf("blocked deletion did not preserve the workload and its registration: %q / %q", out, diag)
	}
	dependencies.Store(false)
	if out, diag := invoke(10); out != "" || !strings.Contains(diag, opID) || complete.Load() != 0 {
		t.Fatal("lost Kaname reply reported completion or didn't identify the pending operation")
	}
	if out, diag := invoke(10); out != "" || !strings.Contains(diag, "Repeat the same delete command") {
		t.Fatal("lost Iori reply did not preserve an exact retry")
	}
	out, diag := invoke(0)
	if !strings.Contains(out, env+" deleted") || !strings.Contains(out, opID) || diag != "" ||
		prepare.Load() != 3 || complete.Load() != 1 || withdrawals.Load() != 2 || reads.Load() != 1 {
		t.Fatal("retry did not recover the original durable operation")
	}
	reserve("second.intent.json", recreated, secondReservation)
	out, diag = invoke(0)
	if !strings.Contains(out, env+" deleted") || !strings.Contains(out, opID) || diag != "" ||
		reservations.Load() != 2 || withdrawals.Load() != 2 || complete.Load() != 1 {
		t.Fatal("repeating deletion of the retired ID affected the new name reservation")
	}
}
