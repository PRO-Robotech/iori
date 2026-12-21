// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ingresslogs reads redacted request events from the private ingress dataset.
package ingresslogs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	queryPath   = "/select/logsql/query"
	dataset     = "envoy_access"
	maxReply    = 128 << 10
	maxLine     = 4 << 10
	maxLookback = int64(24 * time.Hour / time.Second)
	maxWindow   = int64(15 * time.Minute / time.Second)
	maxEvents   = 100
)

var ErrUnavailable = errors.New("ingress log backend unavailable")

type Query struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	Limit int64 `json:"limit"`
}

type Event struct {
	Timestamp     time.Time `json:"timestamp"`
	Method        string    `json:"method"`
	Status        int64     `json:"status"`
	DurationMS    int64     `json:"durationMs"`
	BytesReceived int64     `json:"bytesReceived"`
	BytesSent     int64     `json:"bytesSent"`
}

type Page struct {
	Query
	Events []Event `json:"events"`
}

func (q Query) Valid(now time.Time) bool {
	nowSeconds := now.Unix()
	return q.Start > 0 && q.Start >= nowSeconds-maxLookback && q.Start < q.End && q.End <= nowSeconds &&
		q.End-q.Start <= maxWindow && q.Limit > 0 && q.Limit <= maxEvents
}

type Client struct {
	transport *observabilityhttp.Client
	resolve   observabilityhttp.TenantResolver
	clusterID string
}

// NewVictoriaLogs uses a fixed TLS endpoint. Tenant numbers and the cluster
// filter are server-side inputs and cannot be set by a public query.
func NewVictoriaLogs(clusterID string, loadTLS func() (*tls.Config, error), resolve observabilityhttp.TenantResolver, workload bool) (*Client, error) {
	if !jwsv1.ValidID(clusterID) || loadTLS == nil || resolve == nil {
		return nil, ErrUnavailable
	}
	limit := int64(maxReply)
	if workload {
		limit = maxWorkloadReply
	}
	c, err := newClient(observabilityhttp.Config{URL: observabilityhttp.VictoriaLogsURL, LoadTLS: loadTLS}, limit)
	if err != nil {
		return nil, err
	}
	c.clusterID, c.resolve = clusterID, resolve
	return c, nil
}

func New(queryURL string, credentials *tls.Config) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryURL, TLS: credentials}, maxReply)
}

// NewReloading refreshes the installed mTLS pair and trust for every connection.
func NewReloading(queryURL string, loadTLS func() (*tls.Config, error)) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryURL, LoadTLS: loadTLS}, maxReply)
}

func newClient(config observabilityhttp.Config, maxReplyBytes int64) (*Client, error) {
	config.PathSuffix, config.ReplyType, config.MaxReplyBytes = queryPath, "application/stream+json", maxReplyBytes
	transport, err := observabilityhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &Client{transport: transport}, nil
}

func (c *Client) Read(ctx context.Context, address store.Address, query Query) ([]Event, error) {
	if !observabilityhttp.ValidReadWindow(time.Now(), query.End, query.Valid) || address.AccountID == "" || address.ProjectID == "" ||
		address.ApplicationID == "" || address.EnvironmentID == "" {
		return nil, ErrUnavailable
	}
	raw, err := c.read(ctx, address, query, expression(address))
	if err != nil {
		return nil, err
	}
	return project(raw, address, query)
}

func (c *Client) read(ctx context.Context, address store.Address, query Query, expression string) ([]byte, error) {
	return c.readForm(ctx, address, queryForm(query, expression))
}

func (c *Client) readForm(ctx context.Context, address store.Address, form url.Values) ([]byte, error) {
	tenant := observabilityhttp.ApplicationTenant{AccountID: address.AccountID, ApplicationID: address.ApplicationID}
	if c.resolve != nil {
		if !spec.ValidComponentID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
			!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
			return nil, ErrUnavailable
		}
		reservation, ok, err := c.resolve(ctx, address)
		if err != nil {
			return nil, ErrUnavailable
		}
		if !ok {
			return []byte{}, nil
		}
		tenant = observabilityhttp.ApplicationTenant{Victoria: reservation}
		stream := "{cluster_id=" + strconv.Quote(c.clusterID) + ",account_id=" + strconv.Quote(address.AccountID) +
			",project_id=" + strconv.Quote(address.ProjectID) + ",application_id=" + strconv.Quote(address.ApplicationID) +
			",environment_id=" + strconv.Quote(address.EnvironmentID) + "}"
		form.Set("query", stream+" AND "+form.Get("query"))
	}
	raw, err := c.transport.PostForm(ctx, form, &tenant)
	if err != nil {
		return nil, ErrUnavailable
	}
	return raw, nil
}

func queryForm(query Query, expression string) url.Values {
	return url.Values{
		"query": {expression}, "start": {time.Unix(query.Start, 0).UTC().Format(time.RFC3339)},
		"end": {time.Unix(query.End, 0).UTC().Format(time.RFC3339)}, "limit": {strconv.FormatInt(query.Limit, 10)},
		"timeout": {"1s"}, "allow_partial_response": {"false"},
	}
}

func expression(address store.Address) string {
	return scopeExpression(dataset, address) +
		" | fields _time, source, account_id, project_id, application_id, environment_id, method, status, duration_ms, bytes_received, bytes_sent"
}

func scopeExpression(source string, address store.Address) string {
	return "source:=" + strconv.Quote(source) +
		" AND account_id:=" + strconv.Quote(address.AccountID) +
		" AND project_id:=" + strconv.Quote(address.ProjectID) +
		" AND application_id:=" + strconv.Quote(address.ApplicationID) +
		" AND environment_id:=" + strconv.Quote(address.EnvironmentID)
}

func project(raw []byte, address store.Address, query Query) ([]Event, error) {
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return nil, ErrUnavailable
	}
	events := make([]Event, 0, query.Limit)
	rows := bufio.NewScanner(bytes.NewReader(raw))
	rows.Buffer(make([]byte, 1024), maxLine)
	for rows.Scan() {
		if int64(len(events)) >= query.Limit {
			return nil, ErrUnavailable
		}
		event, ok := readEvent(rows.Bytes(), address, query)
		if !ok {
			return nil, ErrUnavailable
		}
		events = append(events, event)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return events, nil
}

func readEvent(line []byte, address store.Address, query Query) (Event, bool) {
	fields, ok := object(line)
	if !ok {
		return Event{}, false
	}
	for key, value := range map[string]string{
		"source": dataset, "account_id": address.AccountID, "project_id": address.ProjectID,
		"application_id": address.ApplicationID, "environment_id": address.EnvironmentID,
	} {
		if stringField(fields[key]) != value {
			return Event{}, false
		}
	}

	timestamp, err := time.Parse(time.RFC3339Nano, stringField(fields["_time"]))
	if err != nil || timestamp.Unix() < query.Start || timestamp.Unix() >= query.End {
		return Event{}, false
	}
	method := stringField(fields["method"])
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE", "OTHER":
	default:
		return Event{}, false
	}
	event := Event{Timestamp: timestamp.UTC(), Method: method}
	for _, field := range []struct {
		key   string
		value *int64
	}{
		{"status", &event.Status}, {"duration_ms", &event.DurationMS},
		{"bytes_received", &event.BytesReceived}, {"bytes_sent", &event.BytesSent},
	} {
		raw := string(fields[field.key])
		if len(raw) > 0 && raw[0] == '"' {
			raw = stringField(fields[field.key])
		}
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value < 0 || strconv.FormatInt(value, 10) != raw {
			return Event{}, false
		}
		*field.value = value
	}
	if event.Status != 0 && (event.Status < 100 || event.Status > 599) {
		return Event{}, false
	}
	return event, true
}

// object rejects duplicate ownership fields before projection. Unknown fields never leave this package.
func object(line []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, valid := token.(string)
		if err != nil || !valid || fields[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		fields[key] = value
	}
	if last, err := decoder.Token(); err != nil || last != json.Delim('}') {
		return nil, false
	}
	_, err = decoder.Token()
	return fields, errors.Is(err, io.EOF)
}

func stringField(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}
