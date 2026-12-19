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
	"strconv"
	"time"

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
		return scopeName.MatchString(database)
	default:
		return false
	}
}

func (c *Client) ReadWorkload(ctx context.Context, address store.Address, source WorkloadSource,
	database string, query Query,
) ([]WorkloadEvent, error) {
	if !observabilityhttp.ValidReadWindow(time.Now(), query.End, query.Valid) || !source.ValidDatabase(database) ||
		address.AccountID == "" || address.ProjectID == "" || address.ApplicationID == "" || address.EnvironmentID == "" {
		return nil, ErrUnavailable
	}
	raw, err := c.read(ctx, address, query, workloadExpression(address, source, database))
	if err != nil {
		return nil, err
	}
	return projectWorkload(raw, address, source, database, query)
}

func workloadExpression(address store.Address, source WorkloadSource, database string) string {
	filter := scopeExpression(string(source), address)
	if source == DatabaseLogs {
		filter += " AND database_id:=" + strconv.Quote(database)
	}
	return filter + " | fields _time, source, cluster_id, account_id, project_id, application_id, environment_id, database_id, pod_name, container, stream, _msg"
}

func projectWorkload(raw []byte, address store.Address, source WorkloadSource, database string, query Query) ([]WorkloadEvent, error) {
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return nil, ErrUnavailable
	}
	events := make([]WorkloadEvent, 0, query.Limit)
	rows := bufio.NewScanner(bytes.NewReader(raw))
	rows.Buffer(make([]byte, 1024), maxWorkloadLine)
	for rows.Scan() {
		if int64(len(events)) >= query.Limit {
			return nil, ErrUnavailable
		}
		event, ok := readWorkloadEvent(rows.Bytes(), address, source, database, query)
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

func readWorkloadEvent(line []byte, address store.Address, source WorkloadSource, database string, query Query) (WorkloadEvent, bool) {
	fields, ok := object(line)
	if !ok {
		return WorkloadEvent{}, false
	}
	for key, value := range map[string]string{
		"source": string(source), "account_id": address.AccountID, "project_id": address.ProjectID,
		"application_id": address.ApplicationID, "environment_id": address.EnvironmentID,
	} {
		if stringField(fields[key]) != value {
			return WorkloadEvent{}, false
		}
	}
	if rawDB, hasDB := fields["database_id"]; database != "" || hasDB {
		var actualDB *string
		if json.Unmarshal(rawDB, &actualDB) != nil || actualDB == nil || *actualDB != database {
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
