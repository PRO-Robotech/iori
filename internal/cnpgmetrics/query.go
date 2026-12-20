// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package cnpgmetrics reads selected counters and size for an owned CNPG database.
package cnpgmetrics

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	QueryPath     = "/iori-observations/cnpg-database-metrics"
	ExportPath    = "/api/v1/export"
	StreamType    = "application/stream+json"
	MaxReplyBytes = 2 << 20
	namespace     = contract.Namespace
	database      = contract.Database
)

type Query = contract.Query
type Sample = contract.Sample
type Series = contract.Series
type Result = contract.Result

type Ownership = contract.Ownership

var (
	ErrUnavailable = contract.ErrUnavailable
	ErrOwnership   = contract.ErrOwnership
)

type selection struct {
	Query
	ClusterID, ClusterName, ClusterUID, PodName, PodUID string
}

func (s selection) valid(now time.Time) bool {
	return s.Query.Valid(now) && jwsv1.ValidID(s.ClusterID) && contract.ValidPodName(s.ClusterName, s.PodName) &&
		jwsv1.ValidJTI(s.ClusterUID) && jwsv1.ValidJTI(s.PodUID) && s.ClusterUID != s.PodUID
}

func (s selection) form() url.Values {
	return url.Values{
		"cluster": {s.ClusterID}, "clusterName": {s.ClusterName}, "clusterUid": {s.ClusterUID},
		"podName": {s.PodName}, "pod": {s.PodUID},
		"start": {strconv.FormatInt(s.Start, 10)}, "end": {strconv.FormatInt(s.End, 10)},
	}
}

// VictoriaForm admits the typed query emitted by Iori API and translates it
// to the only matching raw-sample selector accepted for that query.
func VictoriaForm(form url.Values, clusterID string, now time.Time) (url.Values, bool) {
	start, startErr := strconv.ParseInt(form.Get("start"), 10, 64)
	end, endErr := strconv.ParseInt(form.Get("end"), 10, 64)
	s := selection{Query: Query{Start: start, End: end},
		ClusterID: form.Get("cluster"), ClusterName: form.Get("clusterName"), ClusterUID: form.Get("clusterUid"),
		PodName: form.Get("podName"), PodUID: form.Get("pod")}
	if startErr != nil || endErr != nil || s.ClusterID != clusterID || !s.valid(now) || s.form().Encode() != form.Encode() {
		return nil, false
	}
	match := `{__name__=~"` + strings.Join(contract.Metrics(), "|") + `",cluster_id=` + strconv.Quote(s.ClusterID) +
		",cnpg_cluster=" + strconv.Quote(s.ClusterName) + ",cnpg_cluster_uid=" + strconv.Quote(s.ClusterUID) +
		",namespace=" + strconv.Quote(namespace) + ",pod=" + strconv.Quote(s.PodName) + ",pod_uid=" + strconv.Quote(s.PodUID) +
		`,cnpg_role="primary",container="postgres",datname=` + strconv.Quote(database) + "}"
	return url.Values{
		"match[]": {match}, "start": {time.UnixMilli(start).UTC().Format(time.RFC3339Nano)},
		"end": {time.UnixMilli(end).UTC().Format(time.RFC3339Nano)},
	}, true
}
