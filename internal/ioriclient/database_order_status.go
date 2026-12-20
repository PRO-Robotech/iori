// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// GetDatabaseOrderStatus reads the current public owner status for one accepted
// order. The source ID was pinned by the caller from the environment catalog.
func (c *Client) GetDatabaseOrderStatus(ctx context.Context, id, requestID, sourceID string) (dborderstatus.Status, ResponseMeta, error) {
	var result dborderstatus.Status
	if !environmentID.MatchString(id) || !databaseidentity.ValidRequestID(requestID) || !databaseidentity.ValidSourceID(sourceID) {
		return result, ResponseMeta{}, inputError("invalid Iori database order target")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/databaseRequests/"+requestID+"/status", nil, nil, "")
	if err != nil {
		return result, meta, err
	}
	invalid := protocolError("invalid Iori database order status response")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || result.EnvironmentID != id || result.RequestID != requestID || result.SourceID != sourceID ||
		result.Class != spec.DatabaseClassPostgresSmall || result.Revision <= 0 || result.EvaluatedAt.IsZero() {
		return dborderstatus.Status{}, meta, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return dborderstatus.Status{}, meta, invalid
	}
	phase, action := dborderstatus.Condition(result.Reason)
	if phase == "" || result.Phase != phase || result.NextAction != action {
		return dborderstatus.Status{}, meta, invalid
	}
	if phase == dborderstatus.Unknown {
		if result.ObservedAt != nil || result.FreshUntil != nil {
			return dborderstatus.Status{}, meta, invalid
		}
	} else if result.ObservedAt == nil || result.FreshUntil == nil ||
		!dborderstatus.FreshWindow(*result.ObservedAt, result.EvaluatedAt, *result.FreshUntil) {
		return dborderstatus.Status{}, meta, invalid
	}
	return result, meta, nil
}
