// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestCNPGWriterGuardAuditFileReturnsEveryCandidateFromItsCut(t *testing.T) {
	query, manager := cnpgWriterGuardAuditFileQuery()
	query.Target.NamespaceTarget = cnpgInstallationNamespace(query.Target.NamespaceTarget)
	query.Target.Namespace = cnpgInfrastructureNamespace
	query.Target.Kind, query.Target.Resource = "DatabaseRole", "databaseroles"
	nonce, _ := strings.CutPrefix(manager, cnpgCreateFieldManagerPrefix)
	query.Target.Name = cnpgWriterGuardProbeName(nonce)
	query.RequestURI = CNPGWriterGuardProbeRequestURI(query.Target, nonce)
	matched := cnpgWriterGuardAuditFileEvent("ResponseComplete", query.AuditID, query.RequestURI)
	wrongURI := cnpgWriterGuardAuditFileEvent("ResponseComplete", query.AuditID, "/api/v1/namespaces")
	wrongID := cnpgWriterGuardAuditFileEvent("ResponseComplete", "other-id",
		"/api/v1/namespaces?fieldManager=other&fieldManager="+strings.Replace(manager, "iori", "%69ori", 1))
	ignored := cnpgWriterGuardAuditFileEvent("ResponseComplete", "other-id", "/api/v1/namespaces?fieldManager="+manager+"-other")
	opening := cnpgWriterGuardAuditFileEvent("RequestReceived", query.AuditID, query.RequestURI)

	prefix := bytes.Join([][]byte{opening, matched, ignored, wrongURI, wrongID, nil}, []byte{'\n'})
	file := append(bytes.Clone(prefix), ignored...)
	cfg, key := cnpgWriterGuardAuditFileConfig(t, query, file)
	cfg.ReadCut = func(_ context.Context, challenged CNPGWriterGuardAuditCutQuery) (CNPGWriterGuardAuditCut, []byte, error) {
		return signCNPGWriterGuardAuditFileCut(t, key, cnpgWriterGuardAuditFileCut(challenged, prefix))
	}
	read, err := NewCNPGWriterGuardAuditFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := read(t.Context(), query)
	if err != nil || got.APIServer != query.APIServer || got.Namespace != query.Target.NamespaceTarget || len(got.Events) != 3 {
		t.Fatalf("cut returned %d matches or lost its enrollment: %v", len(got.Events), err)
	}
	for i, expected := range [][]byte{matched, wrongURI, wrongID} {
		if !bytes.Equal(got.Events[i], expected) {
			t.Fatalf("match %d changed or was skipped", i)
		}
	}
}

func TestCNPGWriterGuardAuditFileRejectsUntrustedCuts(t *testing.T) {
	query, _ := cnpgWriterGuardAuditFileQuery()
	event := cnpgWriterGuardAuditFileEvent("ResponseComplete", query.AuditID, query.RequestURI)
	prefix := append(bytes.Clone(event), '\n')
	for _, tc := range []struct {
		name   string
		file   []byte
		change func(*CNPGWriterGuardAuditCut)
		want   error
	}{
		{name: "different API server lifetime", file: prefix, want: dborderowner.ErrDenied,
			change: func(cut *CNPGWriterGuardAuditCut) { cut.Query.APIServer.UID = uid(921) }},
		{name: "old challenge", file: prefix, want: dborderowner.ErrDenied,
			change: func(cut *CNPGWriterGuardAuditCut) { cut.Query.Challenge = uid(922) }},
		{name: "stale observation", file: prefix, want: dborderowner.ErrDenied,
			change: func(cut *CNPGWriterGuardAuditCut) { cut.ObservedAt = time.Now().UTC().Add(-10 * time.Second) }},
		{name: "truncated file", file: event, want: dborderowner.ErrUnavailable},
		{name: "rewritten prefix", file: bytes.Replace(prefix, []byte("ResponseComplete"), []byte("ResponseStartedx"), 1),
			want: dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, key := cnpgWriterGuardAuditFileConfig(t, query, tc.file)
			cfg.ReadCut = func(_ context.Context, challenged CNPGWriterGuardAuditCutQuery) (CNPGWriterGuardAuditCut, []byte, error) {
				cut := cnpgWriterGuardAuditFileCut(challenged, prefix)
				if tc.change != nil {
					tc.change(&cut)
				}
				return signCNPGWriterGuardAuditFileCut(t, key, cut)
			}
			read, err := NewCNPGWriterGuardAuditFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := read(t.Context(), query); !errors.Is(err, tc.want) || len(got.Events) != 0 {
				t.Fatalf("untrusted cut returned %d records: %v", len(got.Events), err)
			}
		})
	}
}

func TestCNPGWriterGuardAuditFileRejectsInvalidEvidence(t *testing.T) {
	query, _ := cnpgWriterGuardAuditFileQuery()
	event := cnpgWriterGuardAuditFileEvent("ResponseComplete", query.AuditID, query.RequestURI)
	prefix := append(bytes.Clone(event), '\n')
	ambiguous := append([]byte(`{"auditID":"competing",`), event[1:]...)
	for _, tc := range []struct {
		name             string
		prefix           []byte
		corruptSignature bool
		want             error
	}{
		{name: "wrong signature", prefix: prefix, corruptSignature: true, want: dborderowner.ErrDenied},
		{name: "unterminated signed prefix", prefix: event, want: dborderowner.ErrUnavailable},
		{name: "ambiguous signed JSON", prefix: bytes.Join([][]byte{event, ambiguous, nil}, []byte{'\n'}),
			want: dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, key := cnpgWriterGuardAuditFileConfig(t, query, tc.prefix)
			cfg.ReadCut = func(_ context.Context, challenged CNPGWriterGuardAuditCutQuery) (CNPGWriterGuardAuditCut, []byte, error) {
				cut, signature, err := signCNPGWriterGuardAuditFileCut(t, key, cnpgWriterGuardAuditFileCut(challenged, tc.prefix))
				if tc.corruptSignature {
					signature[0] ^= 1
				}
				return cut, signature, err
			}
			read, err := NewCNPGWriterGuardAuditFile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := read(t.Context(), query); !errors.Is(err, tc.want) || len(got.Events) != 0 {
				t.Fatalf("invalid evidence returned %d records: %v", len(got.Events), err)
			}
		})
	}
	cut := cnpgWriterGuardAuditFileCut(CNPGWriterGuardAuditCutQuery{CNPGWriterGuardProbeAuditQuery: query, Challenge: uid(923)}, prefix)
	cut.CoveredThrough = query.FinishedAt
	if _, err := CNPGWriterGuardAuditCutProofBody(cut); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("cut missing the closing skew allowance returned %v", err)
	}
}

func cnpgWriterGuardAuditFileQuery() (CNPGWriterGuardProbeAuditQuery, string) {
	target := fixtureTarget()
	now := time.Now().UTC()
	nonce := uid(917)
	return CNPGWriterGuardProbeAuditQuery{
		APIServer: CNPGWriterGuardAPIServer{Origin: "https://api.fixture.test", UID: uid(918), SPKISHA256: sha256.Sum256([]byte("api"))},
		CNPGQualificationAuditQuery: CNPGQualificationAuditQuery{Target: target, RequestURI: CNPGWriterGuardProbeRequestURI(target, nonce),
			AuditID: uid(919), StartedAt: now.Add(-25 * time.Second), FinishedAt: now.Add(-24 * time.Second)},
	}, cnpgCreateFieldManagerPrefix + nonce
}

func cnpgWriterGuardAuditFileEvent(stage, id, uri string) []byte {
	raw, _ := json.Marshal(map[string]string{"apiVersion": "audit.k8s.io/v1", "kind": "Event", "level": "RequestResponse",
		"stage": stage, "auditID": id, "requestURI": uri})
	return raw
}

func cnpgWriterGuardAuditFileConfig(t *testing.T, query CNPGWriterGuardProbeAuditQuery, raw []byte) (CNPGWriterGuardAuditFileConfig, ed25519.PrivateKey) {
	t.Helper()
	// testing.TempDir can return a group-writable child under the runner's
	// umask. The audit reader requires a protected physical path.
	directory, err := os.MkdirTemp("/tmp", "iori-cnpg-writer-audit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	physical, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physical, "native-audit.jsonl")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := trustedfile.Read(path, cnpgWriterGuardMaxAuditFile, false)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("native audit fixture failed the trusted-file check: %v", err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return CNPGWriterGuardAuditFileConfig{APIServer: query.APIServer,
		Namespace: query.Target.NamespaceTarget, Path: path, CutPublicKey: publicKey}, privateKey
}

func cnpgWriterGuardAuditFileCut(query CNPGWriterGuardAuditCutQuery, prefix []byte) CNPGWriterGuardAuditCut {
	return CNPGWriterGuardAuditCut{Query: query, CoveredFrom: query.StartedAt.Add(-cnpgAuditClockSkew),
		CoveredThrough: query.FinishedAt.Add(cnpgAuditClockSkew), ObservedAt: time.Now().UTC(),
		PrefixBytes: len(prefix), PrefixSHA256: sha256.Sum256(prefix)}
}

func signCNPGWriterGuardAuditFileCut(t *testing.T, key ed25519.PrivateKey, cut CNPGWriterGuardAuditCut) (CNPGWriterGuardAuditCut, []byte, error) {
	t.Helper()
	message, err := CNPGWriterGuardAuditCutProofBody(cut)
	if err != nil {
		t.Fatal(err)
	}
	return cut, ed25519.Sign(key, message), nil
}
