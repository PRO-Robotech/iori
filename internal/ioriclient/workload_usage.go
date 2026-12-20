// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func (c *Client) ReadWorkloadUsage(ctx context.Context, envID string) (contract.Snapshot, ResponseMeta, error) {
	if !environmentID.MatchString(envID) {
		return contract.Snapshot{}, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+envID+"/resources", nil, nil, "")
	if err != nil {
		return contract.Snapshot{}, meta, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var result contract.Snapshot
	if _, err := jcs.Transform(raw); err != nil || decoder.Decode(&result) != nil ||
		decoder.Decode(new(json.RawMessage)) != io.EOF || !result.Valid(envID) {
		return contract.Snapshot{}, meta, protocolError("invalid Iori workload usage response")
	}
	return result, meta, nil
}
