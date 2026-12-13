// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxJobFenceAuditFileBytes = 32 << 20

// JobFenceCreateAuditFile reads the enrolled kube-apiserver's protected JSONL
// audit sink. Only the trusted writer may append or rotate the file. Enroll a
// sink that records Metadata ResponseComplete for live batch/v1 Job CREATE.
// An unavailable, rotated-out or incomplete record leaves the dispatch
// unresolved. Kubernetes admits Audit-ID from the HTTP client, so the lookup
// also matches the authenticated writer and refuses ambiguity for that writer.
type JobFenceCreateAuditFile struct {
	path string
}

func NewJobFenceCreateAuditFile(path string) (*JobFenceCreateAuditFile, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		len(path) > 4096 || strings.IndexByte(path, 0) >= 0 {
		return nil, ErrInvalidConfig
	}
	return &JobFenceCreateAuditFile{path: path}, nil
}

func (f *JobFenceCreateAuditFile) ReadJobFenceCreateAudit(ctx context.Context, auditID, writer, writerUID string) ([]byte, error) {
	if f == nil || ctx == nil || !validJobFenceAuditPrincipal(auditID, writer, writerUID) {
		return nil, ErrInvalidJobQuery
	}
	if ctx.Err() != nil {
		return nil, unavailable(ctx)
	}
	raw, err := trustedfile.Read(f.path, maxJobFenceAuditFileBytes, false)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return nil, unavailable(ctx)
	}
	match, err := selectJobFenceCreateAudit(ctx, raw, auditID, writer, writerUID)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(match), nil
}

func selectJobFenceCreateAudit(ctx context.Context, raw []byte, auditID, writer, writerUID string) ([]byte, error) {
	var match []byte
	var requested, completedRequest time.Time
	for len(raw) != 0 && ctx.Err() == nil {
		line, rest, complete := bytes.Cut(raw, []byte{'\n'})
		if !complete || len(line) > MaxMetadataAuditEventBytes || !utf8.Valid(line) {
			return nil, ErrInvalidJobFenceCreateAudit
		}
		raw = rest
		var kind, version, id, stage string
		var actor, stamp json.RawMessage
		if readObject(line, map[string]any{
			"kind": &kind, "apiVersion": &version, "auditID": &id, "stage": &stage, "user": &actor,
			"requestReceivedTimestamp": &stamp,
		}) != nil || kind != "Event" || version != "audit.k8s.io/v1" || id == "" {
			return nil, ErrInvalidJobFenceCreateAudit
		}
		if id != auditID {
			continue
		}
		var name, uid string
		if readObject(actor, map[string]any{"username": &name, "uid": &uid}) != nil {
			return nil, ErrInvalidJobFenceCreateAudit
		}
		if name != writer || uid != writerUID {
			continue
		}
		var received time.Time
		if json.Unmarshal(stamp, &received) != nil || received.IsZero() {
			return nil, ErrInvalidJobFenceCreateAudit
		}
		switch stage {
		case "RequestReceived":
			if !requested.IsZero() || match != nil {
				return nil, ErrInvalidJobFenceCreateAudit
			}
			requested = received
		case "ResponseComplete":
			if match != nil {
				return nil, ErrInvalidJobFenceCreateAudit
			}
			match, completedRequest = line, received
		default:
			return nil, ErrInvalidJobFenceCreateAudit
		}
	}
	if match == nil || ctx.Err() != nil || (!requested.IsZero() && !requested.Equal(completedRequest)) {
		return nil, unavailable(ctx)
	}
	return match, nil
}
