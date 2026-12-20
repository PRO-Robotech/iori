// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

const (
	MaxLogWindow = 15 * time.Minute
	MaxLogEvents = 100
)

// LogQuery describes the half-open log window in Unix seconds.
type LogQuery struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	Limit int   `json:"limit"`
}

func (q LogQuery) Valid() bool {
	return q.Start > 0 && q.End > q.Start && q.End-q.Start <= int64(MaxLogWindow/time.Second) &&
		q.Limit >= 1 && q.Limit <= MaxLogEvents
}

func (q LogQuery) contains(at time.Time) bool {
	second := at.Unix()
	return q.Start <= second && second < q.End
}

type IngressLogEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Method        string    `json:"method"`
	Status        int64     `json:"status"`
	DurationMS    int64     `json:"durationMs"`
	BytesReceived int64     `json:"bytesReceived"`
	BytesSent     int64     `json:"bytesSent"`
}

func (e IngressLogEvent) validLogEvent(query LogQuery) bool {
	return query.contains(e.Timestamp)
}

type WorkloadLogEvent struct {
	Timestamp time.Time `json:"timestamp"`
	PodName   string    `json:"podName"`
	Container string    `json:"container"`
	Stream    string    `json:"stream"`
	Message   string    `json:"message"`
}

func (e WorkloadLogEvent) validLogEvent(query LogQuery) bool {
	return query.contains(e.Timestamp) && e.PodName != "" && len(e.PodName) <= 253 &&
		nameform.OK(e.Container) && (e.Stream == "stdout" || e.Stream == "stderr")
}

type LogPage[Event any] struct {
	LogQuery
	Events []Event `json:"events"`
}

func (c *Client) ReadIngressLogs(ctx context.Context, id string, query LogQuery) (*LogPage[IngressLogEvent], ResponseMeta, error) {
	return readLogs[IngressLogEvent](ctx, c, id, "ingressLogs", "", query)
}

func (c *Client) ReadBuildLogs(ctx context.Context, id string, query LogQuery) (*LogPage[WorkloadLogEvent], ResponseMeta, error) {
	return readLogs[WorkloadLogEvent](ctx, c, id, "buildLogs", "", query)
}

func (c *Client) ReadApplicationLogs(ctx context.Context, id string, query LogQuery) (*LogPage[WorkloadLogEvent], ResponseMeta, error) {
	return readLogs[WorkloadLogEvent](ctx, c, id, "applicationLogs", "", query)
}

func (c *Client) ReadDatabaseLogs(ctx context.Context, id, database string, query LogQuery) (*LogPage[WorkloadLogEvent], ResponseMeta, error) {
	if !nameform.OK(database) {
		return nil, ResponseMeta{}, inputError("invalid Iori database request ID")
	}
	return readLogs[WorkloadLogEvent](ctx, c, id, "databaseLogs", database, query)
}

func readLogs[Event interface{ validLogEvent(LogQuery) bool }](
	ctx context.Context, c *Client, id, route, database string, query LogQuery,
) (*LogPage[Event], ResponseMeta, error) {
	if !environmentID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	if !query.Valid() {
		return nil, ResponseMeta{}, inputError("invalid Iori log time window or limit")
	}
	params := url.Values{
		"start": {strconv.FormatInt(query.Start, 10)},
		"end":   {strconv.FormatInt(query.End, 10)},
		"limit": {strconv.Itoa(query.Limit)},
	}
	if database != "" {
		params.Set("database", database)
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/"+route, params, nil, "")
	if err != nil {
		return nil, meta, err
	}
	var page LogPage[Event]
	invalid := protocolError("invalid Iori log response")
	if json.Unmarshal(raw, &page) != nil || page.LogQuery != query || page.Events == nil || len(page.Events) > query.Limit {
		return nil, meta, invalid
	}
	for _, event := range page.Events {
		if !event.validLogEvent(query) {
			return nil, meta, invalid
		}
	}
	return &page, meta, nil
}
