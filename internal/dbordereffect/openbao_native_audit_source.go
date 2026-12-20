// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const maxOpenBaoNativeAuditFile = 32 << 20

// OpenBaoNativeAuditSourceConfig binds an approved KV prefix to the local
// OpenBao file audit device and salt epoch. Use the exact path enrolled with
// NewOpenBaoBindingAuditEnrollment. The operator must provision the sole,
// HMAC-enabled file sink and preserve its append-only history from before
// the first dispatch of this generation. Retire the generation before
// rotation, truncation or a change of device, salt, or audit settings.
type OpenBaoNativeAuditSourceConfig struct {
	Source          OpenBaoAuditSource
	Path            string
	VaultPathPrefix string
}

// OpenBaoNativeAuditSource reads one protected local journal. An open file
// descriptor pins the inode until Close. Each successful snapshot extends
// a checked prefix of that inode. The file supplier and local filesystem
// are inside the operator's trust boundary.
type OpenBaoNativeAuditSource struct {
	cfg        OpenBaoNativeAuditSourceConfig
	gate       chan struct{}
	file       *os.File
	identity   os.FileInfo
	prefixSize int
	prefixHash [sha256.Size]byte
	retired    bool
}

func NewOpenBaoNativeAuditSource(cfg OpenBaoNativeAuditSourceConfig) (*OpenBaoNativeAuditSource, error) {
	prefix := cfg.Source.Vault.KVMount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if !validOpenBaoBindingAudit(cfg.Source) || !filepath.IsAbs(cfg.Path) || filepath.Clean(cfg.Path) != cfg.Path ||
		cfg.Path == "/" || len(cfg.Path) > 4096 || strings.ContainsAny(cfg.Path, "\x00\r\n") ||
		!strings.HasPrefix(cfg.VaultPathPrefix, prefix) || cfg.VaultPathPrefix == prefix ||
		!validBindingCoordinate(cfg.Source.Vault, probe) {
		return nil, dborderowner.ErrInvalid
	}
	file, err := openOpenBaoNativeAuditFile(cfg.Path)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, dborderowner.ErrUnavailable
	}
	s := &OpenBaoNativeAuditSource{
		cfg: cfg, gate: make(chan struct{}, 1), file: file, identity: info,
		prefixHash: sha256.Sum256(nil),
	}
	ctx, cancel := context.WithTimeout(context.Background(), vaultkv.MaxOperationTime)
	defer cancel()
	raw, state := s.readSnapshot(ctx)
	defer clear(raw)
	if state == nil || !s.confirmSnapshot(ctx, state, raw) {
		_ = s.Close()
		return nil, dborderowner.ErrUnavailable
	}
	return s, nil
}

// Close releases the pinned journal. A closed source cannot be reopened.
func (s *OpenBaoNativeAuditSource) Close() error {
	if s == nil || s.gate == nil {
		return nil
	}
	s.gate <- struct{}{}
	defer func() { <-s.gate }()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

// ReadAudit implements OpenBaoBindingObserverConfig.ReadAudit. The query comes
// from the observer's verified dispatch and independent issuance record. It can
// select evidence inside the pinned journal, without supplying that evidence.
func (s *OpenBaoNativeAuditSource) ReadAudit(ctx context.Context, query OpenBaoBindingAuditQuery) (OpenBaoBindingAuditBatch, error) {
	var batch OpenBaoBindingAuditBatch
	if s == nil || !s.accepts(query) {
		return batch, dborderowner.ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return batch, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, vaultkv.MaxOperationTime)
	defer cancel()
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return batch, dborderowner.ErrUnavailable
	}
	raw, state := s.readSnapshot(ctx)
	defer clear(raw)
	if state == nil {
		return batch, dborderowner.ErrUnavailable
	}
	records := selectOpenBaoNativeAudit(ctx, raw, query)
	if !s.confirmSnapshot(ctx, state, raw) || len(records) != 2 {
		return batch, dborderowner.ErrUnavailable
	}
	return OpenBaoBindingAuditBatch{Source: s.cfg.Source, Complete: true, Records: records}, nil
}

func (s *OpenBaoNativeAuditSource) accepts(query OpenBaoBindingAuditQuery) bool {
	binding := query.Target.Binding
	return query.Source == s.cfg.Source && query.Target.Vault == s.cfg.Source.Vault &&
		jwsv1.ValidJTI(query.BrokerRequestID) && auditHMAC(query.AccessorHash) && auditHMAC(query.CorrelationHash) &&
		bindingSourceID.MatchString(binding.SourceID) && binding.LogicalVersion == "initial" &&
		binding.Reference.Path == s.cfg.VaultPathPrefix+"/"+binding.SourceID &&
		validBindingCoordinate(s.cfg.Source.Vault, binding.Reference)
}

func (s *OpenBaoNativeAuditSource) statPath() os.FileInfo {
	if s.file == nil || s.retired {
		return nil
	}
	file, err := openOpenBaoNativeAuditFile(s.cfg.Path)
	if err != nil {
		s.retired = true
		return nil
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(s.identity, info) || info.Size() < int64(s.prefixSize) || info.Size() > maxOpenBaoNativeAuditFile {
		s.retired = true
		return nil
	}
	return info
}

func (s *OpenBaoNativeAuditSource) readSnapshot(ctx context.Context) ([]byte, os.FileInfo) {
	if ctx.Err() != nil {
		return nil, nil
	}
	state := s.statPath()
	if state == nil {
		return nil, nil
	}
	raw := make([]byte, int(state.Size()))
	const chunkSize = 128 << 10
	for offset := 0; offset < len(raw); offset += chunkSize {
		if ctx.Err() != nil {
			clear(raw)
			return nil, nil
		}
		if _, err := s.file.ReadAt(raw[offset:min(offset+chunkSize, len(raw))], int64(offset)); err != nil {
			s.retired = true
			clear(raw)
			return nil, nil
		}
	}
	if sha256.Sum256(raw[:s.prefixSize]) != s.prefixHash {
		s.retired = true
		clear(raw)
		return nil, nil
	}
	return raw, state
}

func (s *OpenBaoNativeAuditSource) confirmSnapshot(ctx context.Context, state os.FileInfo, raw []byte) bool {
	digest := sha256.Sum256(raw)
	current := s.statPath()
	if current == nil {
		return false
	}
	if current.Size() < state.Size() ||
		(current.Size() == state.Size() && !current.ModTime().Equal(state.ModTime())) {
		s.retired = true
		return false
	}
	if current.Size() != state.Size() || ctx.Err() != nil {
		return false
	}
	s.prefixSize, s.prefixHash = len(raw), digest
	return true
}
