// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// ReadDatabaseMetrics binds the response to the exact catalog entry. The
// server selects the physical database and the current primary independently.
func (c *Client) ReadDatabaseMetrics(ctx context.Context, envID, requestID, sourceID string, window contract.PublicWindow) (contract.PublicResponse, ResponseMeta, error) {
	var empty contract.PublicResponse
	query, ok := window.Query(time.Now())
	if !ok || !environmentID.MatchString(envID) || !databaseidentity.ValidRequestID(requestID) || !databaseidentity.ValidSourceID(sourceID) {
		return empty, ResponseMeta{}, inputError("invalid Iori PostgreSQL order or metrics window")
	}
	params := url.Values{"start": {strconv.FormatInt(window.Start, 10)}, "end": {strconv.FormatInt(window.End, 10)}}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+envID+"/databaseRequests/"+requestID+"/metrics", params, nil, "")
	if err != nil {
		return empty, meta, err
	}
	var response contract.PublicResponse
	invalid := protocolError("invalid Iori database metrics response")
	if len(raw) > 2<<20 {
		return empty, meta, invalid
	}
	// JSON numbers, including a legitimate zero, must be explicitly present.
	// Re-encoding the closed schema also rejects unexpected routing labels.
	canonical, err := jcs.Transform(raw)
	if err != nil || !jwsv1.DecodeCanonical(canonical, &response) || response.EnvironmentID != envID ||
		response.RequestID != requestID || response.SourceID != sourceID || response.Revision <= 0 ||
		response.PublicWindow != window || !(contract.Result{Query: query, Series: response.Series}).Valid(query) {
		return empty, meta, invalid
	}
	return response, meta, nil
}
