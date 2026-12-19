// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const cnpgWriterGuardMaxAuditFile = 32 << 20

// CNPGWriterGuardAuditCutQuery challenges the separately enrolled audit source
// to close the exact probe's audit window.
type CNPGWriterGuardAuditCutQuery struct {
	CNPGWriterGuardProbeAuditQuery
	Challenge string
}

// CNPGWriterGuardAuditCut authenticates a newline-terminated prefix of the
// enrolled API-server lifetime's native audit JSONL. Coverage includes all
// ResponseComplete candidates for the query, including competing or denied
// requests. The audit authority must establish continuous, complete history
// before signing, including through the skew allowance on either end of the
// probe. A timestamp or the presence of one matching line does not close the
// window.
type CNPGWriterGuardAuditCut struct {
	Query          CNPGWriterGuardAuditCutQuery
	CoveredFrom    time.Time
	CoveredThrough time.Time
	ObservedAt     time.Time
	PrefixBytes    int
	PrefixSHA256   [sha256.Size]byte
}

// ReadCNPGWriterGuardAuditCut returns the source authority's completed cut and
// its Ed25519 signature. The callback must respect the collection deadline.
type ReadCNPGWriterGuardAuditCut func(context.Context, CNPGWriterGuardAuditCutQuery) (CNPGWriterGuardAuditCut, []byte, error)

// CNPGWriterGuardAuditFileConfig binds a protected local file and a separate
// audit authority key to one API-server and namespace lifetime. ReadCut obtains
// a fresh signed cut from that authority. The authority must pin the configured
// log source and its policy, and refuse a cut on any uncertainty about dropped,
// truncated, unflushed or replaced history.
type CNPGWriterGuardAuditFileConfig struct {
	APIServer    CNPGWriterGuardAPIServer
	Namespace    NamespaceTarget
	Path         string
	CutPublicKey ed25519.PublicKey
	ReadCut      ReadCNPGWriterGuardAuditCut
}

// NewCNPGWriterGuardAuditFile verifies the signed cut before using the raw
// records in the protected local file. Appends beyond the signed prefix do not
// change the cut. An unreadable, oversized or different prefix fails closed.
func NewCNPGWriterGuardAuditFile(cfg CNPGWriterGuardAuditFileConfig) (ReadCNPGWriterGuardProbeAudit, error) {
	if !cfg.APIServer.valid() || !cnpgWriterGuardNamespaceValid(cfg.Namespace) ||
		!filepath.IsAbs(cfg.Path) || filepath.Clean(cfg.Path) != cfg.Path || cfg.Path == "/" ||
		len(cfg.Path) > 4096 || strings.IndexByte(cfg.Path, 0) >= 0 ||
		len(cfg.CutPublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.CutPublicKey, make([]byte, ed25519.PublicKeySize)) ||
		cfg.ReadCut == nil {
		return nil, dborderowner.ErrInvalid
	}
	publicKey := bytes.Clone(cfg.CutPublicKey)
	return func(ctx context.Context, query CNPGWriterGuardProbeAuditQuery) (CNPGWriterGuardProbeAuditBatch, error) {
		var empty CNPGWriterGuardProbeAuditBatch
		manager := cnpgWriterGuardAuditManager(query)
		if manager == "" || query.APIServer != cfg.APIServer || query.Target.NamespaceTarget != cfg.Namespace {
			return empty, dborderowner.ErrDenied
		}
		if ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}

		query.StartedAt, query.FinishedAt = query.StartedAt.UTC(), query.FinishedAt.UTC()
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		challenged := CNPGWriterGuardAuditCutQuery{CNPGWriterGuardProbeAuditQuery: query, Challenge: challenge.String()}
		started := time.Now()
		cut, signature, err := cfg.ReadCut(ctx, challenged)
		finished := time.Now()
		if err != nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		message, err := CNPGWriterGuardAuditCutProofBody(cut)
		if err != nil || cut.Query != challenged ||
			!freshMaterialRead(cut.ObservedAt, started.Add(-cnpgAuditClockSkew), finished.Add(cnpgAuditClockSkew)) ||
			!ed25519.Verify(publicKey, message, signature) {
			return empty, dborderowner.ErrDenied
		}

		raw, err := trustedfile.Read(cfg.Path, cnpgWriterGuardMaxAuditFile, false)
		defer clear(raw)
		if err != nil || ctx.Err() != nil || len(raw) < cut.PrefixBytes ||
			sha256.Sum256(raw[:cut.PrefixBytes]) != cut.PrefixSHA256 {
			return empty, dborderowner.ErrUnavailable
		}
		events, err := cnpgWriterGuardAuditCandidates(ctx, raw[:cut.PrefixBytes], query.AuditID, manager)
		if err != nil {
			return empty, err
		}
		return CNPGWriterGuardProbeAuditBatch{APIServer: cfg.APIServer,
			CNPGQualificationAuditBatch: CNPGQualificationAuditBatch{Namespace: cfg.Namespace, Events: events}}, nil
	}, nil
}

// CNPGWriterGuardAuditCutProofBody gives the enrolled audit authority the exact
// domain-separated message to sign after it has closed the audit window.
func CNPGWriterGuardAuditCutProofBody(cut CNPGWriterGuardAuditCut) ([]byte, error) {
	query := cut.Query
	if cnpgWriterGuardAuditManager(query.CNPGWriterGuardProbeAuditQuery) == "" ||
		!jwsv1.ValidJTI(query.Challenge) || cut.PrefixBytes <= 0 || cut.PrefixBytes > cnpgWriterGuardMaxAuditFile ||
		cut.PrefixSHA256 == ([sha256.Size]byte{}) ||
		cut.CoveredFrom.IsZero() || cut.CoveredFrom.After(query.StartedAt.Add(-cnpgAuditClockSkew)) ||
		cut.CoveredThrough.Before(query.FinishedAt.Add(cnpgAuditClockSkew)) || cut.ObservedAt.Before(cut.CoveredThrough) {
		return nil, dborderowner.ErrInvalid
	}
	cut.Query.StartedAt, cut.Query.FinishedAt = query.StartedAt.UTC(), query.FinishedAt.UTC()
	cut.CoveredFrom, cut.CoveredThrough, cut.ObservedAt = cut.CoveredFrom.UTC(), cut.CoveredThrough.UTC(), cut.ObservedAt.UTC()
	raw, err := json.Marshal(cut)
	if err != nil || len(raw) > 16<<10 {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/writer-guard-audit-file-cut/v1\x00"), raw...), nil
}

func cnpgWriterGuardAuditManager(query CNPGWriterGuardProbeAuditQuery) string {
	if !query.APIServer.valid() || !jwsv1.ValidJTI(query.AuditID) || query.StartedAt.IsZero() ||
		query.FinishedAt.Before(query.StartedAt) || query.FinishedAt.Sub(query.StartedAt) > cnpgWriterGuardMaxExchange ||
		len(query.RequestURI) > 4096 {
		return ""
	}
	uri, err := url.ParseRequestURI(query.RequestURI)
	if err != nil {
		return ""
	}
	manager := uri.Query().Get("fieldManager")
	nonce, ok := strings.CutPrefix(manager, cnpgCreateFieldManagerPrefix)
	if !ok || nonce == query.AuditID || query.RequestURI != CNPGWriterGuardProbeRequestURI(query.Target, nonce) {
		return ""
	}
	return manager
}

func cnpgWriterGuardAuditCandidates(ctx context.Context, raw []byte, auditID, manager string) ([][]byte, error) {
	var events [][]byte
	for len(raw) > 0 && ctx.Err() == nil {
		line, rest, complete := bytes.Cut(raw, []byte{'\n'})
		if !complete {
			return nil, dborderowner.ErrUnavailable
		}
		event := jsonObject(line)
		if event["apiVersion"] != "audit.k8s.io/v1" || event["kind"] != "Event" {
			return nil, dborderowner.ErrUnavailable
		}
		switch event["stage"] {
		case "ResponseComplete":
			id, _ := event["auditID"].(string)
			requestURI, _ := event["requestURI"].(string)
			uri, err := url.ParseRequestURI(requestURI)
			if id == "" || err != nil {
				return nil, dborderowner.ErrUnavailable
			}
			if id == auditID || slices.Contains(uri.Query()["fieldManager"], manager) {
				events = append(events, bytes.Clone(line))
			}
		case "RequestReceived", "ResponseStarted", "Panic":
		default:
			return nil, dborderowner.ErrUnavailable
		}
		raw = rest
	}
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return events, nil
}
