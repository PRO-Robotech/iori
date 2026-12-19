// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGNativeAuditCutQuery identifies exactly one read in an enrolled API server
// lifetime. Use Create or Qualification, and leave the other field zero.
type CNPGNativeAuditCutQuery struct {
	APIServer     CNPGWriterGuardAPIServer
	Create        CNPGCreateAuditQuery        `json:",omitzero"`
	Qualification CNPGQualificationAuditQuery `json:",omitzero"`
	Challenge     string
}

// CNPGNativeAuditCut certifies a complete prefix of the original API server
// JSONL stream. The separate authority certifies continuity from before any
// dispatch in the enrolled CREATE history, or throughout the qualification
// request's clock-skew window. It refuses gaps, truncation, sink errors and
// unflushed matching requests. One record or a timestamp alone is insufficient.
type CNPGNativeAuditCut struct {
	Query          CNPGNativeAuditCutQuery
	CoveredFrom    time.Time
	CoveredThrough time.Time
	ObservedAt     time.Time
	PrefixBytes    int
	PrefixSHA256   [sha256.Size]byte
}

// ReadCNPGNativeAuditCut obtains the completed cut and its signature before
// the collection context's deadline.
type ReadCNPGNativeAuditCut func(context.Context, CNPGNativeAuditCutQuery) (CNPGNativeAuditCut, []byte, error)

// CNPGNativeAuditSourceConfig enrolls one Kind API server, namespace lifetime,
// protected audit file and independent audit-cut authority. Use a dedicated
// policy limited to the covered CNPG CREATE resources and read-only file access.
type CNPGNativeAuditSourceConfig struct {
	APIServer    CNPGWriterGuardAPIServer
	Namespace    NamespaceTarget
	Path         string
	CutPublicKey ed25519.PublicKey
	ReadCut      ReadCNPGNativeAuditCut
}

type CNPGNativeAuditSource struct{ cfg CNPGNativeAuditSourceConfig }

var (
	_ ReadCNPGCreateAudit        = (*CNPGNativeAuditSource)(nil).ReadCreateAudit
	_ ReadCNPGQualificationAudit = (*CNPGNativeAuditSource)(nil).ReadQualificationAudit
)

func NewCNPGNativeAuditSource(cfg CNPGNativeAuditSourceConfig) (*CNPGNativeAuditSource, error) {
	if !cfg.APIServer.valid() || !observedNamespaceValid(cfg.Namespace) || cfg.ReadCut == nil ||
		len(cfg.CutPublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.CutPublicKey, make([]byte, ed25519.PublicKeySize)) ||
		!validCNPGNativeAuditPath(cfg.Path) {
		return nil, dborderowner.ErrInvalid
	}
	cfg.CutPublicKey = bytes.Clone(cfg.CutPublicKey)
	return &CNPGNativeAuditSource{cfg: cfg}, nil
}

func validCNPGNativeAuditPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && len(path) <= 4096 && strings.IndexByte(path, 0) < 0
}

func (s *CNPGNativeAuditSource) ReadCreateAudit(ctx context.Context, query CNPGCreateAuditQuery) (CNPGCreateAuditBatch, error) {
	if s == nil || query.Target.NamespaceTarget != s.cfg.Namespace || !validCNPGNativeCreateAuditQuery(query) {
		return CNPGCreateAuditBatch{}, dborderowner.ErrDenied
	}
	events, err := s.read(ctx, CNPGNativeAuditCutQuery{APIServer: s.cfg.APIServer, Create: query})
	if err != nil {
		return CNPGCreateAuditBatch{}, err
	}
	return CNPGCreateAuditBatch{Namespace: s.cfg.Namespace, Events: events}, nil
}

func (s *CNPGNativeAuditSource) ReadQualificationAudit(ctx context.Context, query CNPGQualificationAuditQuery) (CNPGQualificationAuditBatch, error) {
	if s == nil || query.Target.NamespaceTarget != s.cfg.Namespace || cnpgNativeQualificationAuditManager(query) == "" {
		return CNPGQualificationAuditBatch{}, dborderowner.ErrDenied
	}
	query.StartedAt, query.FinishedAt = query.StartedAt.UTC(), query.FinishedAt.UTC()
	events, err := s.read(ctx, CNPGNativeAuditCutQuery{APIServer: s.cfg.APIServer, Qualification: query})
	if err != nil {
		return CNPGQualificationAuditBatch{}, err
	}
	return CNPGQualificationAuditBatch{Namespace: s.cfg.Namespace, Events: events}, nil
}

func (s *CNPGNativeAuditSource) read(ctx context.Context, query CNPGNativeAuditCutQuery) ([][]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, cnpgWriterGuardMaxExchange)
	defer cancel()
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	query.Challenge = challenge.String()
	started := time.Now().UTC()
	cut, signature, err := s.cfg.ReadCut(ctx, query)
	finished := time.Now().UTC()
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	message, err := CNPGNativeAuditCutProofBody(cut)
	if err != nil || cut.Query != query || !freshMaterialRead(cut.ObservedAt, started.Add(-cnpgAuditClockSkew), finished.Add(cnpgAuditClockSkew)) ||
		(query.Create != (CNPGCreateAuditQuery{}) && cut.CoveredThrough.Before(started.Add(-cnpgAuditClockSkew))) ||
		!ed25519.Verify(s.cfg.CutPublicKey, message, signature) {
		return nil, dborderowner.ErrDenied
	}
	raw, err := readCNPGNativeAuditPrefix(s.cfg.Path, cut.PrefixBytes)
	defer clear(raw)
	if err != nil || ctx.Err() != nil || sha256.Sum256(raw) != cut.PrefixSHA256 {
		return nil, dborderowner.ErrUnavailable
	}
	return cnpgNativeAuditCandidates(ctx, raw, cut)
}

// CNPGNativeAuditCutProofBody is the domain-separated message the audit
// authority signs after checking completeness on the enrolled sink.
func CNPGNativeAuditCutProofBody(cut CNPGNativeAuditCut) ([]byte, error) {
	query := cut.Query
	if !query.APIServer.valid() || !jwsv1.ValidJTI(query.Challenge) || cut.PrefixBytes <= 0 ||
		cut.PrefixBytes > cnpgWriterGuardMaxAuditFile || cut.PrefixSHA256 == ([sha256.Size]byte{}) ||
		cut.CoveredFrom.IsZero() || cut.CoveredThrough.Before(cut.CoveredFrom) || cut.ObservedAt.Before(cut.CoveredThrough) {
		return nil, dborderowner.ErrInvalid
	}
	if query.Create == (CNPGCreateAuditQuery{}) {
		qualification := query.Qualification
		if cnpgNativeQualificationAuditManager(qualification) == "" ||
			cut.CoveredFrom.After(qualification.StartedAt.Add(-cnpgAuditClockSkew)) ||
			cut.CoveredThrough.Before(qualification.FinishedAt.Add(cnpgAuditClockSkew)) {
			return nil, dborderowner.ErrInvalid
		}
		cut.Query.Qualification.StartedAt, cut.Query.Qualification.FinishedAt = qualification.StartedAt.UTC(), qualification.FinishedAt.UTC()
	} else if query.Qualification != (CNPGQualificationAuditQuery{}) || !validCNPGNativeCreateAuditQuery(query.Create) {
		return nil, dborderowner.ErrInvalid
	}
	cut.CoveredFrom, cut.CoveredThrough, cut.ObservedAt = cut.CoveredFrom.UTC(), cut.CoveredThrough.UTC(), cut.ObservedAt.UTC()
	raw, err := json.Marshal(cut)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/native-audit-cut/v1\x00"), raw...), nil
}

func validCNPGNativeAuditTarget(target CreateTarget) bool {
	return observedNamespaceValid(target.NamespaceTarget) && target.Resource != "" &&
		cnpgResource(target.Kind) == target.Resource && objectName(target.Name)
}

func validCNPGNativeCreateAuditQuery(query CNPGCreateAuditQuery) bool {
	return validCNPGNativeAuditTarget(query.Target) && objectName(query.WebhookName) && strings.Contains(query.WebhookName, ".") &&
		jwsv1.ValidJTI(query.AdmissionUID) && jwsv1.ValidJTI(query.CNPGAttemptID)
}

func cnpgNativeQualificationAuditManager(query CNPGQualificationAuditQuery) string {
	const prefix = "iori-db-qualify-v1-"
	if !validCNPGNativeAuditTarget(query.Target) || !jwsv1.ValidJTI(query.AuditID) || query.StartedAt.IsZero() ||
		query.FinishedAt.Before(query.StartedAt) || query.FinishedAt.Sub(query.StartedAt) > cnpgWriterGuardMaxExchange {
		return ""
	}
	options := cnpgNativeAuditNamespacePath(query.Target.Namespace) + query.Target.Resource + "?dryRun=All&fieldManager=" + prefix
	suffix, expectedURI := strings.CutPrefix(query.RequestURI, options)
	nonce, strict := strings.CutSuffix(suffix, "&fieldValidation=Strict")
	if !expectedURI || !strict || !jwsv1.ValidJTI(nonce) || nonce == query.AuditID {
		return ""
	}
	return prefix + nonce
}

func cnpgNativeAuditNamespacePath(namespace string) string {
	return "/apis/" + cnpgGroup + "/" + cnpgVersion + "/namespaces/" + namespace + "/"
}
