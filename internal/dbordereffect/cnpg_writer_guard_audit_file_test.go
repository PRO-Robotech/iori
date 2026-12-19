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
	matchedEvent := cnpgWriterGuardAuditFileEvent(query)
	matched := encodeCNPGNativeAuditTestEvent(t, matchedEvent)
	opening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(matchedEvent))
	competingQuery := query
	competingQuery.Target.Kind, competingQuery.Target.Resource = "Cluster", "clusters"
	competingQuery.RequestURI = cnpgNativeAuditNamespacePath(query.Target.Namespace) + "clusters?fieldManager=other&fieldManager=" +
		strings.Replace(manager, "iori", "%69ori", 1)
	competingQuery.AuditID = uid(920)
	competingEvent := cnpgWriterGuardAuditFileEvent(competingQuery)
	competingEvent["user"] = map[string]any{"username": "another-writer", "uid": "other-uid"}
	competing := encodeCNPGNativeAuditTestEvent(t, competingEvent)
	competingOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(competingEvent))
	foreignQuery := query
	foreignQuery.Target.Namespace = "other-namespace"
	foreignQuery.RequestURI = strings.Replace(query.RequestURI, query.Target.Namespace, foreignQuery.Target.Namespace, 1)
	foreignQuery.AuditID = uid(924)
	foreignEvent := cnpgWriterGuardAuditFileEvent(foreignQuery)
	foreignOpening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(foreignEvent))
	ignored := encodeCNPGNativeAuditTestEvent(t, foreignEvent)
	oldQuery := query
	oldQuery.AuditID, oldQuery.StartedAt, oldQuery.FinishedAt = uid(925), query.StartedAt.Add(-time.Minute), query.FinishedAt.Add(-time.Minute)
	old := cnpgWriterGuardAuditFileEvent(oldQuery)
	prefix := cnpgNativeAuditTestPrefix(encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(old)), encodeCNPGNativeAuditTestEvent(t, old),
		competingOpening, opening, foreignOpening, matched, competing)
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
	if err != nil || got.APIServer != query.APIServer || got.Namespace != query.Target.NamespaceTarget || len(got.Events) != 2 {
		t.Fatalf("cut returned %d matches or lost its enrollment: %v", len(got.Events), err)
	}
	for i, expected := range [][]byte{matched, competing} {
		if !bytes.Equal(got.Events[i], expected) {
			t.Fatalf("match %d changed or was skipped", i)
		}
	}
}

func TestCNPGWriterGuardAuditFileRejectsUntrustedCuts(t *testing.T) {
	query, _ := cnpgWriterGuardAuditFileQuery()
	completed := cnpgWriterGuardAuditFileEvent(query)
	opening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(completed))
	event := encodeCNPGNativeAuditTestEvent(t, completed)
	prefix := cnpgNativeAuditTestPrefix(opening, event)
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
	completed := cnpgWriterGuardAuditFileEvent(query)
	opening := encodeCNPGNativeAuditTestEvent(t, cnpgNativeAuditTestOpening(completed))
	event := encodeCNPGNativeAuditTestEvent(t, completed)
	prefix := cnpgNativeAuditTestPrefix(opening, event)
	ambiguous := append([]byte(`{"auditID":"competing",`), event[1:]...)
	for _, tc := range []struct {
		name             string
		prefix           []byte
		corruptSignature bool
		want             error
	}{
		{name: "wrong signature", prefix: prefix, corruptSignature: true, want: dborderowner.ErrDenied},
		{name: "unterminated signed prefix", prefix: event, want: dborderowner.ErrUnavailable},
		{name: "completion without opening", prefix: cnpgNativeAuditTestPrefix(event), want: dborderowner.ErrUnavailable},
		{name: "opening without completion", prefix: cnpgNativeAuditTestPrefix(opening), want: dborderowner.ErrUnavailable},
		{name: "ambiguous signed JSON", prefix: cnpgNativeAuditTestPrefix(opening, ambiguous),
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

func cnpgWriterGuardAuditFileEvent(query CNPGWriterGuardProbeAuditQuery) map[string]any {
	event := cnpgNativeAuditTestQualificationEvent(query.CNPGQualificationAuditQuery)
	event["responseStatus"] = map[string]any{"code": 403, "status": "Failure", "reason": "Forbidden"}
	event["responseObject"] = map[string]any{"apiVersion": "v1", "kind": "Status", "code": 403, "status": "Failure", "reason": "Forbidden"}
	return event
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
