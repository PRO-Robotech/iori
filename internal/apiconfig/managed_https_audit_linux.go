//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// The installed audit sink is mounted read-only into the controller. Use the
// existing bounded JSONL reader to reject duplicate terminal events for the
// same writer and Audit-ID. ManagedHTTPSAdmission verifies the exact resource,
// level and webhook annotation before using a returned event.
func openManagedHTTPSAudit(path string) (func(context.Context, string, string, string) ([]byte, error), error) {
	sink, err := kubeobserve.NewJobFenceCreateAuditFile(path)
	if err != nil {
		return nil, errors.New("managed HTTPS requires a valid Kubernetes audit sink path")
	}
	const auditFileLimit = 32 << 20
	raw, err := trustedfile.Read(path, auditFileLimit, false)
	clear(raw)
	if err != nil {
		return nil, errors.New("managed HTTPS requires a readable protected Kubernetes audit sink")
	}
	return sink.ReadJobFenceCreateAudit, nil
}
