// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type openBaoAuditCoverageRequest struct {
	Version        int    `json:"version"`
	Challenge      string `json:"challenge"`
	InstallationID string `json:"installationId"`
	DeviceID       string `json:"deviceId"`
	DeviceEpoch    string `json:"deviceEpoch"`
}

type openBaoAuditCoverageResponse struct {
	Request     openBaoAuditCoverageRequest `json:"request"`
	CoveredFrom time.Time                   `json:"coveredFrom"`
	ObservedAt  time.Time                   `json:"observedAt"`
}

func (cfg openBaoAuditProjectionConfig) coverageRequest(raw []byte) (openBaoAuditCoverageRequest, bool) {
	var r openBaoAuditCoverageRequest
	ok := decodeDatabaseOwnerPacket(raw, &r) && r.Version == dbordereffect.OpenBaoAuditProjectionVersion && jwsv1.ValidJTI(r.Challenge) &&
		r.InstallationID == cfg.InstallationID && r.DeviceID == cfg.DeviceID && r.DeviceEpoch == cfg.DeviceEpoch
	return r, ok
}

func (r *assignmentDatabaseOpenBaoAuditReader) confirmCoverage(ctx context.Context, policy dbordereffect.OpenBaoAuditProjectionPolicy) error {
	if ctx == nil || ctx.Err() != nil || !policy.Valid() {
		return dborderowner.ErrUnavailable
	}
	challenge, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	request := openBaoAuditCoverageRequest{Version: dbordereffect.OpenBaoAuditProjectionVersion, Challenge: challenge.String(),
		InstallationID: policy.InstallationID, DeviceID: policy.DeviceID, DeviceEpoch: policy.DeviceEpoch}
	body, err := json.Marshal(request)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	started := time.Now().UTC()
	raw, err := r.coverage.Post(ctx, body)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	var response openBaoAuditCoverageResponse
	skew := policy.ClockUncertainty
	if !decodeDatabaseOwnerPacket(raw, &response) || response.Request != request || response.CoveredFrom.IsZero() ||
		response.ObservedAt.Before(started.Add(-skew)) || response.ObservedAt.After(time.Now().UTC().Add(skew)) ||
		response.CoveredFrom.After(response.ObservedAt) || response.CoveredFrom.Add(skew).After(started) {
		return dborderowner.ErrUnavailable
	}
	return nil
}
