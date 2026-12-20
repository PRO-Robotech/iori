//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeDatabaseOrderRuntimeLoadsWriterGuard(t *testing.T) {
	dir := protectedFixtureDir(t)
	writer := databaseOrderGuardWriter(t, dir)
	projection := filepath.Join(dir, testGeneration)
	if err := os.Mkdir(projection, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(writer.CAFile, filepath.Join(projection, "kubernetes-ca.crt")); err != nil {
		t.Fatal(err)
	}
	link(t, testGeneration, filepath.Join(dir, "..data"))
	writer.CAFile = filepath.Join(dir, "kubernetes-ca.crt")
	link(t, "..data/kubernetes-ca.crt", writer.CAFile)
	cnpg := dborderbridge.NativeCNPGAuthorities{
		Writer: writer, Observer: dbordereffect.CNPGCreateObserverConfig{WebhookName: "create.iori.example"},
	}
	key, _ := databaseOrderGuardKey(t)
	caPin := sha256.Sum256([]byte("webhook CA"))
	path := writeFile(t, dir, "guard.json", []byte(`{
		"version": 1, "apiServerUid": "00000000-0000-4000-8000-000000000003",
		"validatingWebhookConfiguration": "iori-cnpg-create", "timeout": "2s",
		"endpoint": {"serviceNamespace": "db-infra", "serviceName": "admission", "servicePort": 443,
			"caBundleSha256": "`+hex.EncodeToString(caPin[:])+`"},
		"vwcReadTokenFile": "`+filepath.Join(dir, "vwc-reader.token")+`",
		"leaseFile": "`+filepath.Join(dir, "lease.json")+`",
		"leasePublicKey": "`+base64.RawURLEncoding.EncodeToString(key)+`"
	}`), 0600)
	cfg := NativeDatabaseOrderRuntime{
		Owner: dborderbridge.NativeOwnerConfig{CNPG: cnpg}, GuardConfigFile: path,
	}
	if err := cfg.loadWriterGuard(); err != nil {
		t.Fatal(err)
	}
	guard := cfg.Owner.CNPG.Guard
	if server := guard.APIServer(); server.Origin != writer.Origin || server.SPKISHA256 != writer.ServerSPKISHA256 ||
		server.UID != "00000000-0000-4000-8000-000000000003" ||
		!guard.CoversWriter(writer, cnpg.Observer.WebhookName) || guard.CoversWriter(writer, "foreign.iori.example") {
		t.Fatal("file-backed guard did not retain the installed writer and API-server enrollment")
	}
	if until, err := guard.Confirm(t.Context(), writer.Namespace, writer.Writer); !errors.Is(err, dborderowner.ErrUnavailable) || !until.IsZero() {
		t.Fatalf("missing signed lease confirmed a write deadline: %v, %v", until, err)
	}
	if err := cfg.loadWriterGuard(); err == nil {
		t.Fatal("accepted both a supplied and a file-backed guard")
	}
	cfg.Owner.CNPG = cnpg
	cfg.Owner.CNPG.Plan.ApprovalKey = key
	if err := cfg.loadWriterGuard(); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("reused qualification approval key as guard signatory: %v", err)
	}
}

func TestCNPGWriterGuardCollectorLoadsIndependentAuditEnrollment(t *testing.T) {
	dir := protectedFixtureDir(t)
	writer := databaseOrderGuardWriter(t, dir)
	approval, _ := databaseOrderGuardKey(t)
	profile := dbordereffect.CNPGOrderPlanProfile{
		Namespace: writer.Namespace, Writer: writer.Writer, StorageClass: "fixture-path", StorageGiB: 4,
		OperatorImage:          "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:" + strings.Repeat("a", 64),
		PostgresImage:          "ghcr.io/cloudnative-pg/postgresql:18.5@sha256:" + strings.Repeat("b", 64),
		AdmissionProfileDigest: "sha256:" + strings.Repeat("c", 64),
		CPURequestMilli:        250, CPULimitMilli: 1000, MemoryRequestMiB: 256, MemoryLimitMiB: 1024,
	}
	fence, _ := databaseOrderGuardKey(t)
	lease, signingKey := databaseOrderGuardKey(t)
	cut, _ := databaseOrderGuardKey(t)
	cfg := dbordereffect.CNPGWriterGuardCollectorConfig{
		Profile: profile, PlanApprovalKey: approval, Namespace: writer.Namespace, Writer: writer.Writer, CAFile: writer.CAFile, Timeout: time.Second,
		APIServer: dbordereffect.CNPGWriterGuardAPIServer{
			Origin: writer.Origin, UID: "00000000-0000-4000-8000-000000000003", SPKISHA256: writer.ServerSPKISHA256,
		},
		VWCName: "iori-cnpg-create", WebhookName: "create.iori.example", SigningKey: signingKey, FencePublicKey: fence,
		Endpoint: dbordereffect.CNPGWriterGuardWebhookEndpoint{
			URL: "https://admission.example" + dbordereffect.AdmissionPath, CABundleSHA256: sha256.Sum256([]byte("webhook CA")),
		},
		Credentials: func(context.Context, dbordereffect.NamespaceTarget, dbordereffect.WriterIdentity) (string, error) {
			t.Fatal("retrieved a writer credential without the live VWC and fence")
			return "", dborderowner.ErrUnavailable
		},
		VerifyNamespace: func(context.Context, dbordereffect.NamespaceTarget) error { return dborderowner.ErrUnavailable },
		ReadVWC: func(context.Context, dbordereffect.CNPGWriterGuardVWCQuery) (dbordereffect.CNPGWriterGuardVWCRead, error) {
			return dbordereffect.CNPGWriterGuardVWCRead{}, dborderowner.ErrUnavailable
		},
		ReadFence: func(context.Context, dbordereffect.CNPGWriterGuardFenceQuery) (dbordereffect.CNPGWriterGuardFenceObservation, []byte, error) {
			return dbordereffect.CNPGWriterGuardFenceObservation{}, nil, dborderowner.ErrUnavailable
		},
	}
	readCut := func(context.Context, dbordereffect.CNPGWriterGuardAuditCutQuery) (dbordereffect.CNPGWriterGuardAuditCut, []byte, error) {
		return dbordereffect.CNPGWriterGuardAuditCut{}, nil, dborderowner.ErrUnavailable
	}
	writeAuditEnrollment := func(key ed25519.PublicKey) string {
		t.Helper()
		raw, err := json.Marshal(cnpgWriterGuardAuditFile{
			Version: 1, AuditFile: filepath.Join(dir, "audit.jsonl"), CutPublicKey: base64.RawURLEncoding.EncodeToString(key),
		})
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, dir, "audit-source.json", raw, 0600)
	}
	path := writeAuditEnrollment(cut)
	if collector, err := loadCNPGWriterGuardCollector(cfg, path, readCut); err != nil || collector == nil {
		t.Fatalf("configured signed audit reader failed to load: %v", err)
	}
	if artifact, err := CollectCNPGWriterGuardLease(t.Context(), cfg, path, readCut); !errors.Is(err, dborderowner.ErrUnavailable) || len(artifact) != 0 {
		t.Fatalf("missing native evidence produced an artifact: %v", err)
	}
	if _, err := loadCNPGWriterGuardCollector(cfg, path, nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("loaded the collector without a challenged audit authority: %v", err)
	}
	for _, reused := range []ed25519.PublicKey{fence, lease, approval} {
		if _, err := loadCNPGWriterGuardCollector(cfg, writeAuditEnrollment(reused), readCut); !errors.Is(err, dborderowner.ErrInvalid) {
			t.Fatalf("reused an operator key as the independent audit authority: %v", err)
		}
	}
}

func databaseOrderGuardWriter(t *testing.T, dir string) dbordereffect.CNPGCreateClientConfig {
	t.Helper()
	ca, _ := writeTLSFiles(t, dir)
	return dbordereffect.CNPGCreateClientConfig{
		Origin: "https://kubernetes.example:6443", CAFile: ca, ServerSPKISHA256: sha256.Sum256([]byte("serving key")),
		Namespace: dbordereffect.NamespaceTarget{
			Scope: dborderowner.Scope{InstallationID: "installation", Address: store.Address{
				AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
			}},
			ClusterID: "cluster", Namespace: "db-infra", NamespaceUID: "00000000-0000-4000-8000-000000000001",
		},
		Writer: dbordereffect.WriterIdentity{Username: "system:serviceaccount:db-infra:effect-writer", UID: "00000000-0000-4000-8000-000000000002"},
	}
}

func databaseOrderGuardKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}
