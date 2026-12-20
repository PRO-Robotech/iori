// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ingresslogs

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpglogs"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const databaseFilter = ` AND database_id:=%q AND cluster_id:=%q AND cnpg_cluster_uid:=%q AND cnpg_database_uid:=%q AND pod_uid:=%q AND pod_name:=%q`

type databaseLogSelector struct {
	request, cluster, clusterUID, databaseUID, podUID, pod string
}

func (s databaseLogSelector) valid() bool {
	end := strings.LastIndexByte(s.pod, '-')
	return databaseidentity.ValidRequestID(s.request) && jwsv1.ValidID(s.cluster) &&
		jwsv1.ValidJTI(s.clusterUID) && jwsv1.ValidJTI(s.databaseUID) && jwsv1.ValidJTI(s.podUID) &&
		s.clusterUID != s.databaseUID && s.clusterUID != s.podUID && s.databaseUID != s.podUID &&
		end > 0 && contract.ValidPodName(s.pod[:end], s.pod)
}

func (s databaseLogSelector) expression(address store.Address) string {
	return scopeExpression(string(DatabaseLogs), address) +
		fmt.Sprintf(databaseFilter, s.request, s.cluster, s.clusterUID, s.databaseUID, s.podUID, s.pod) +
		` AND container:="postgres" AND stream:="stdout"` +
		" | fields _time, source, account_id, project_id, application_id, environment_id, database_id, cluster_id, cnpg_cluster_uid, cnpg_database_uid, pod_uid, pod_name, container, stream, severity, sqlstate"
}

// ReadDatabase projects only finite diagnostic codes from the currently
// verified provider lifetime. PostgreSQL text is never a response field.
func (c *Client) ReadDatabase(ctx context.Context, address store.Address, request string, ownership contract.Ownership, query Query) ([]WorkloadEvent, error) {
	now := time.Now()
	selectDB := databaseLogSelector{request, ownership.ClusterID, ownership.ClusterUID, ownership.DatabaseUID, ownership.PodUID, ownership.PodName}
	if c == nil || c.transport == nil || ctx == nil || ctx.Err() != nil || !observabilityhttp.ValidReadWindow(now, query.End, query.Valid) ||
		!ownership.Valid(now) || !selectDB.valid() ||
		address.AccountID == "" || address.ProjectID == "" || address.ApplicationID == "" || address.EnvironmentID == "" {
		return nil, ErrUnavailable
	}
	start, end := time.Unix(query.Start, 0), time.Unix(query.End, 0)
	if start.Before(ownership.Since) {
		start = ownership.Since
	}
	if end.After(ownership.ObservedAt) {
		end = ownership.ObservedAt
	}
	if !start.Before(end) {
		return []WorkloadEvent{}, nil
	}
	// VictoriaLogs start and end are inclusive. Keep our requested end and
	// the upper observation bound exclusive down to the nanosecond.
	raw, err := c.readForm(ctx, address, databaseLogForm(start, end.Add(-time.Nanosecond), query, selectDB.expression(address)))
	if err != nil {
		return nil, err
	}
	return scanWorkload(raw, query.Limit, func(line []byte) (WorkloadEvent, bool) {
		return selectDB.event(line, address, start, end)
	})
}

func databaseLogForm(start, last time.Time, q Query, expression string) url.Values {
	form := queryForm(q, expression)
	form.Set("start", start.UTC().Format(time.RFC3339Nano))
	form.Set("end", last.UTC().Format(time.RFC3339Nano))
	return form
}

func validateDatabaseLogForm(form url.Values, address store.Address, start, last, now time.Time, limit int64) bool {
	var selector databaseLogSelector
	_, filter, found := strings.Cut(form.Get("query"), " AND database_id:=")
	if !found || start.IsZero() || last.IsZero() || last.Before(start) || last.After(now) ||
		last.Sub(start) >= time.Duration(maxWindow)*time.Second || limit < 1 || limit > maxEvents ||
		!observabilityhttp.ValidReadWindow(now, last.Unix(), func(at time.Time) bool { return start.Unix() >= at.Unix()-maxLookback }) {
		return false
	}
	if _, err := fmt.Sscanf(" AND database_id:="+filter, databaseFilter, &selector.request, &selector.cluster,
		&selector.clusterUID, &selector.databaseUID, &selector.podUID, &selector.pod); err != nil || !selector.valid() {
		return false
	}
	return form.Encode() == databaseLogForm(start, last, Query{Limit: limit}, selector.expression(address)).Encode()
}

func (s databaseLogSelector) event(line []byte, address store.Address, start, end time.Time) (WorkloadEvent, bool) {
	fields, ok := object(line)
	if !ok || !workloadScope(fields, address, DatabaseLogs) {
		return WorkloadEvent{}, false
	}
	for key, expected := range map[string]string{
		"database_id": s.request, "cluster_id": s.cluster, "cnpg_cluster_uid": s.clusterUID, "cnpg_database_uid": s.databaseUID,
		"pod_uid": s.podUID, "pod_name": s.pod, "container": "postgres", "stream": "stdout",
	} {
		if stringField(fields[key]) != expected {
			return WorkloadEvent{}, false
		}
	}
	timestamp, err := time.Parse(time.RFC3339Nano, stringField(fields["_time"]))
	message, known := cnpglogs.Diagnostic(stringField(fields["severity"]), stringField(fields["sqlstate"]))
	if err != nil || timestamp.Before(start) || !timestamp.Before(end) || !known {
		return WorkloadEvent{}, false
	}
	return WorkloadEvent{Timestamp: timestamp.UTC(), PodName: s.pod, Container: "postgres", Stream: "stdout", Message: message}, true
}
