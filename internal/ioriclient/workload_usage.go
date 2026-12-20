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
	return c.readWorkloadUsage(ctx, envID, false)
}

func (c *Client) ReadWorkloadUsageWithIO(ctx context.Context, envID string) (contract.Snapshot, ResponseMeta, error) {
	return c.readWorkloadUsage(ctx, envID, true)
}

func (c *Client) readWorkloadUsage(ctx context.Context, envID string, includeIO bool) (contract.Snapshot, ResponseMeta, error) {
	if !environmentID.MatchString(envID) {
		return contract.Snapshot{}, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	path := environmentsPath + envID + "/resources"
	var raw []byte
	var meta ResponseMeta
	var err error
	if includeIO {
		raw, meta, err = c.readWithRetry(ctx, path, nil, readRetryPolicy{preference: contract.IOPreference})
	} else {
		raw, meta, err = c.do(ctx, http.MethodGet, path, nil, nil, "")
	}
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
	if includeIO {
		for i := range result.Components {
			row := &result.Components[i]
			if row.Network == nil {
				row.Network = &contract.NetworkUsage{Status: contract.NotReported}
			}
			if row.BlockIO == nil {
				row.BlockIO = &contract.BlockIOUsage{Status: contract.NotReported}
			}
		}
	}
	return result, meta, nil
}
