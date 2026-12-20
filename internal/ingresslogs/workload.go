// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type WorkloadSource string

const (
	BuildLogs       WorkloadSource = "iori_build"
	ApplicationLogs WorkloadSource = "iori_app"
	DatabaseLogs    WorkloadSource = "iori_database"

	maxWorkloadMessage = 4096
	maxWorkloadLine    = 32 << 10
	maxWorkloadReply   = maxEvents * maxWorkloadLine
)

var scopeName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type WorkloadEvent struct {
	Timestamp time.Time `json:"timestamp"`
	PodName   string    `json:"podName"`
	Container string    `json:"container"`
	Stream    string    `json:"stream"`
	Message   string    `json:"message"`
}

type WorkloadPage struct {
	Query
	Events []WorkloadEvent `json:"events"`
}

func NewWorkload(queryURL string, credentials *tls.Config) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryURL, TLS: credentials}, maxWorkloadReply)
}

// NewWorkloadReloading refreshes the installed mTLS pair and trust for every connection.
func NewWorkloadReloading(queryURL string, loadTLS func() (*tls.Config, error)) (*Client, error) {
	return newClient(observabilityhttp.Config{URL: queryURL, LoadTLS: loadTLS}, maxWorkloadReply)
}

func (source WorkloadSource) ValidDatabase(database string) bool {
	switch source {
	case BuildLogs, ApplicationLogs:
		return database == ""
	case DatabaseLogs:
		return databaseidentity.ValidRequestID(database)
	default:
		return false
	}
}

func (c *Client) ReadWorkload(ctx context.Context, address store.Address, source WorkloadSource,
	database string, query Query,
) ([]WorkloadEvent, error) {
	if !observabilityhttp.ValidReadWindow(time.Now(), query.End, query.Valid) || source == DatabaseLogs || !source.ValidDatabase(database) ||
		address.AccountID == "" || address.ProjectID == "" || address.ApplicationID == "" || address.EnvironmentID == "" {
		return nil, ErrUnavailable
	}
	raw, err := c.read(ctx, address, query, workloadExpression(address, source))
	if err != nil {
		return nil, err
	}
	return projectWorkload(raw, address, source, query)
}

func workloadExpression(address store.Address, source WorkloadSource) string {
	return scopeExpression(string(source), address) +
		" | fields _time, source, cluster_id, account_id, project_id, application_id, environment_id, database_id, pod_name, container, stream, _msg"
}

func projectWorkload(raw []byte, address store.Address, source WorkloadSource, query Query) ([]WorkloadEvent, error) {
	return scanWorkload(raw, query.Limit, func(line []byte) (WorkloadEvent, bool) {
		return readWorkloadEvent(line, address, source, query)
	})
}

func scanWorkload(raw []byte, limit int64, project func([]byte) (WorkloadEvent, bool)) ([]WorkloadEvent, error) {
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return nil, ErrUnavailable
	}
	events := make([]WorkloadEvent, 0, limit)
	rows := bufio.NewScanner(bytes.NewReader(raw))
	rows.Buffer(make([]byte, 1024), maxWorkloadLine)
	for rows.Scan() {
		if int64(len(events)) >= limit {
			return nil, ErrUnavailable
		}
		event, ok := project(rows.Bytes())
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

func readWorkloadEvent(line []byte, address store.Address, source WorkloadSource, query Query) (WorkloadEvent, bool) {
	fields, ok := object(line)
	if !ok || !workloadScope(fields, address, source) {
		return WorkloadEvent{}, false
	}
	if rawDB, hasDB := fields["database_id"]; hasDB {
		var actualDB *string
		if json.Unmarshal(rawDB, &actualDB) != nil || actualDB == nil || *actualDB != "" {
			return WorkloadEvent{}, false
		}
	}
	timestamp, err := time.Parse(time.RFC3339Nano, stringField(fields["_time"]))
	if err != nil || timestamp.Unix() < query.Start || timestamp.Unix() >= query.End ||
		!scopeName.MatchString(stringField(fields["cluster_id"])) {
		return WorkloadEvent{}, false
	}
	event := WorkloadEvent{Timestamp: timestamp.UTC(), PodName: stringField(fields["pod_name"]),
		Container: stringField(fields["container"]), Stream: stringField(fields["stream"])}
	var message *string
	if event.PodName == "" || len(event.PodName) > 253 || !scopeName.MatchString(event.Container) ||
		(event.Stream != "stdout" && event.Stream != "stderr") ||
		json.Unmarshal(fields["_msg"], &message) != nil || message == nil || len(*message) > maxWorkloadMessage {
		return WorkloadEvent{}, false
	}
	event.Message = *message
	return event, true
}

func workloadScope(fields map[string]json.RawMessage, address store.Address, source WorkloadSource) bool {
	return stringField(fields["source"]) == string(source) && stringField(fields["account_id"]) == address.AccountID &&
		stringField(fields["project_id"]) == address.ProjectID && stringField(fields["application_id"]) == address.ApplicationID &&
		stringField(fields["environment_id"]) == address.EnvironmentID
}
