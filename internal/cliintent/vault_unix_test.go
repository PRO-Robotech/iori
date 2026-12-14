//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	vaultTestEnvironment = "ien-0123456789abcdefg"
	vaultTestSecret      = "ise-0123456789abcdefg"
	vaultTestConfig      = "icf-0123456789abcdefg"
)

var vaultTestActor = Actor{SubjectID: "user:usr_subject", ClientID: "uoc_client"}

func TestVaultJournalReplayAndReceipt(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, action, method, path, itemID, outcome, registration string
		kind                                                      Kind
		expected, version                                         int64
	}{
		{"create secret", "create", http.MethodPost, "/iori/v1/secrets", vaultTestSecret, "created", "pending", Secret, 0, 1},
		{"create config", "create", http.MethodPost, "/iori/v1/configs", vaultTestConfig, "created", "pending", Config, 0, 1},
		{"update secret", "update", http.MethodPatch, "/iori/v1/secrets/" + vaultTestSecret, vaultTestSecret, "updated", "registered", Secret, 2, 4},
		{"update config", "update", http.MethodPatch, "/iori/v1/configs/" + vaultTestConfig, vaultTestConfig, "updated", "registered", Config, 2, 4},
		{"delete secret", "delete", http.MethodDelete, "/iori/v1/secrets/" + vaultTestSecret + "?expectedVersion=3", vaultTestSecret, "deleted", "registered", Secret, 3, 3},
		{"delete config", "delete", http.MethodDelete, "/iori/v1/configs/" + vaultTestConfig + "?expectedVersion=3", vaultTestConfig, "deleted", "registered", Config, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
			path := filepath.Join(dir, "intent.json")
			mutation := VaultMutation{Action: tc.action, ExpectedVersion: tc.expected}
			var body []byte
			name := "vault-settings"
			switch tc.action {
			case "create":
				mutation.EnvironmentID = vaultTestEnvironment
				// Keep the create name omitted to exercise the server's ID-derived default.
				name = tc.itemID
				body = []byte(`{"environmentId":"` + vaultTestEnvironment + `","values":{"SETTING":"sensitive-fixture","ZONE":""}}`)
			case "update":
				mutation.ItemID = tc.itemID
				body = []byte(`{"expectedVersion":"2","values":{"SETTING":"sensitive-fixture","ZONE":""}}`)
			case "delete":
				mutation.ItemID = tc.itemID
			}
			if len(body) != 0 {
				mutation.ValuesPath = filepath.Join(dir, "values.json")
				if err := os.WriteFile(mutation.ValuesPath, []byte(`{"SETTING":"sensitive-fixture","ZONE":""}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			first, err := CreateVault(ctx, path, tc.kind, testOrigin, vaultTestActor, mutation, body)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = first.Close() })
			initial := first.Record()
			if initial.Kind != tc.kind || initial.Method != tc.method || initial.Path != tc.path ||
				initial.Vault == nil || *initial.Vault != mutation || initial.Receipt != nil {
				t.Fatal("Vault journal did not preserve the initial identity")
			}
			raw, err := os.ReadFile(path)
			if err != nil || bytes.Contains(raw, []byte("sensitive-fixture")) || bytes.Contains(raw, []byte(fingerprint(body))) ||
				bytes.Contains(raw, []byte("bodySha256")) || initial.BodyHMAC == "" {
				t.Fatalf("Vault journal did not persist only keyed fingerprints: %v", err)
			}
			keyPath := filepath.Join(os.Getenv("XDG_STATE_HOME"), "iori", vaultKeyName)
			key, err := os.ReadFile(keyPath)
			if err != nil || len(key) != vaultKeySize || bytes.Contains(raw, key) {
				t.Fatalf("missing separate HMAC key: %v", err)
			}
			st, err := os.Stat(keyPath)
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatalf("HMAC key is unprotected: %v", err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}

			resumed, err := Open(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = resumed.Close() })
			record := resumed.Record()
			if record.IdempotencyKey != initial.IdempotencyKey || record.CheckIdentity(testOrigin, vaultTestActor) != nil {
				t.Fatal("resume changed the original key or actor")
			}
			if err := resumed.CheckVaultBody(body); err != nil {
				t.Fatal(err)
			}
			if err := resumed.CheckVaultBody(append(bytes.Clone(body), ' ')); !errors.Is(err, ErrBodyMismatch) {
				t.Fatalf("changed encoded request was accepted: %v", err)
			}

			at := timestamppb.Now()
			item := &ioriv1.VaultItemMetadata{Id: tc.itemID, Kind: string(tc.kind), Name: name, Version: tc.version, Keys: []string{"SETTING", "ZONE"},
				Registration: tc.registration, Address: &ioriv1.EnvironmentAddress{
					AccountId: "acc_account", ProjectId: "prj_project", ApplicationId: "iap-0123456789abcdefg", EnvironmentId: vaultTestEnvironment,
				}}
			if tc.action == "delete" {
				item.DeletedAt = at
			}
			receipt := &ioriv1.VaultItemMutationReceipt{Item: item, Result: tc.outcome, CommittedAt: at}
			for _, keys := range [][]string{nil, {"ZONE", "SETTING"}, {"SETTING", "SETTING"}, {"_iori_operation_reserved"}} {
				invalid := proto.CloneOf(receipt)
				invalid.Item.Keys = keys
				if err := resumed.SaveVaultReceipt(testOperation, invalid, testRequestID); !errors.Is(err, ErrInvalidReceipt) {
					t.Fatalf("accepted a receipt with noncanonical keys %v: %v", keys, err)
				}
			}
			if err := resumed.SaveVaultReceipt(testOperation, receipt, testRequestID); err != nil {
				t.Fatal(err)
			}
			changed := proto.CloneOf(receipt)
			changed.Item.Address.ProjectId = "prj_other"
			if err := resumed.SaveVaultReceipt(testOperation, changed, ""); !errors.Is(err, ErrInvalidReceipt) {
				t.Fatalf("accepted a receipt with a different scope: %v", err)
			}
			if err := resumed.Close(); err != nil {
				t.Fatal(err)
			}
			if mutation.ValuesPath != "" {
				if err := os.Remove(mutation.ValuesPath); err != nil {
					t.Fatal(err)
				}
			}
			known, err := Open(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			defer known.Close()
			if err := known.Record().CheckVaultReceipt(testOperation, receipt); err != nil {
				t.Fatalf("cannot confirm the saved receipt with the values file gone: %v", err)
			}
			changedKeys := proto.CloneOf(receipt)
			changedKeys.Item.Keys = []string{"SETTING", "ZONE2"}
			if err := known.Record().CheckVaultReceipt(testOperation, changedKeys); !errors.Is(err, ErrInvalidReceipt) {
				t.Fatalf("accepted a changed key name after confirming the receipt: %v", err)
			}
			if err := known.Record().CheckVaultReceipt("ior0123456789abcdefh", receipt); !errors.Is(err, ErrInvalidReceipt) {
				t.Fatalf("accepted a different operation ID: %v", err)
			}
		})
	}
}

func TestVaultJournalRejectsTamperingAndPreservesConflict(t *testing.T) {
	ctx := context.Background()
	dir := protectedFixtureDir(t)
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	path := filepath.Join(dir, "intent.json")
	mutation := VaultMutation{Action: "delete", ItemID: vaultTestSecret, ExpectedVersion: 7}
	j, err := CreateVault(ctx, path, Secret, testOrigin, vaultTestActor, mutation, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	if err := j.SaveAttempt(Attempt{Conflict: "SPEC_CONFLICT"}); !errors.Is(err, ErrInvalidAttempt) {
		t.Fatalf("accepted an unrelated conflict: %v", err)
	}
	conflict := Attempt{Conflict: "VAULT_VERSION_CONFLICT", RequestID: testRequestID}
	if err := j.SaveAttempt(conflict); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Record().Attempt; got == nil || *got != conflict {
		t.Fatal("conflict was lost across resume")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{vaultTestSecret, "ise-0123456789abcdefh"},
		{"expectedVersion=7", "expectedVersion=8"},
		{`"expectedVersion":7`, `"expectedVersion":8`},
		{"VAULT_VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"},
		{"https://iori.example", "https://other.example"},
	} {
		tampered := bytes.ReplaceAll(good, []byte(change[0]), []byte(change[1]))
		if bytes.Equal(tampered, good) {
			t.Fatal("journal tamper fixture had no effect")
		}
		if err := os.WriteFile(path, tampered, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, path); !errors.Is(err, ErrIntegrity) && !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("tampered journal was accepted: %v", err)
		}
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(os.Getenv("XDG_STATE_HOME"), "iori", vaultKeyName)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("journal resumed without its original key: %v", err)
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resume regenerated the missing key: %v", err)
	}
}
