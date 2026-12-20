// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadusage reads raw samples for previously verified Pod UIDs.
package workloadusage

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const (
	CPUCounter = "iori_workload_cpu_usage_microseconds_total"
	Memory     = "iori_workload_memory_working_set_bytes"
	PromExport = "/api/v1/export"
	QueryPath  = "/iori-observations/workload-usage"
	StreamType = "application/stream+json"

	// At most 1600 Pod identities can occur in a supported declaration.
	MaxPods       = 50 * contract.MaxComponents
	MaxQueryBytes = 128 << 10
	MaxReplyBytes = 2 << 20
)

type Selection struct {
	ClusterID string
	PodUIDs   []string
	Start     time.Time
	End       time.Time
	IncludeIO bool
	source    Source
}

// Source selects the installed private workload usage measurement format.
type Source string

const (
	SourceCgroup   Source = ""
	SourceCADvisor Source = "cadvisor"
)

func (s Source) valid() bool { return s == SourceCgroup || s == SourceCADvisor }

func (q Selection) Valid(now time.Time) bool {
	if !q.source.valid() || !jwsv1.ValidID(q.ClusterID) || len(q.PodUIDs) == 0 || len(q.PodUIDs) > MaxPods ||
		q.Start.UnixMilli() <= 0 || !q.Start.Before(q.End) ||
		q.End.After(now) || !now.Before(q.Start.Add(contract.Freshness)) ||
		!q.Start.Equal(q.Start.Truncate(time.Millisecond)) || !q.End.Equal(q.End.Truncate(time.Millisecond)) {
		return false
	}
	var previous string
	for _, uid := range q.PodUIDs {
		if !contract.ValidPodUID(uid) || uid <= previous {
			return false
		}
		previous = uid
	}
	return true
}

func (q Selection) form() url.Values {
	form := url.Values{
		"cluster": {q.ClusterID}, "pod": slices.Clone(q.PodUIDs),
		"start": {strconv.FormatInt(q.Start.UnixMilli(), 10)}, "end": {strconv.FormatInt(q.End.UnixMilli(), 10)},
	}
	if q.source != SourceCgroup {
		form.Set("source", string(q.source))
	}
	if q.IncludeIO {
		form.Set("samples", "io")
	}
	return form
}

// VictoriaForm accepts only the typed query emitted by the Iori API and builds
// the private export selector. The caller cannot submit a Victoria expression.
func VictoriaForm(form url.Values, clusterID string, now time.Time) (url.Values, bool) {
	start, startErr := strconv.ParseInt(form.Get("start"), 10, 64)
	end, endErr := strconv.ParseInt(form.Get("end"), 10, 64)
	q := Selection{ClusterID: form.Get("cluster"), PodUIDs: form["pod"],
		Start: time.UnixMilli(start), End: time.UnixMilli(end),
		IncludeIO: form.Get("samples") == "io", source: Source(form.Get("source"))}
	if startErr != nil || endErr != nil || q.ClusterID != clusterID || !q.Valid(now) || q.form().Encode() != form.Encode() ||
		q.IncludeIO && q.source != SourceCADvisor {
		return nil, false
	}
	// Both UID alternatives and the cluster label have already passed their
	// respective canonical grammars.
	names := CPUCounter + "|" + Memory
	if q.source == SourceCADvisor {
		names = cadvisorCPU + "|" + cadvisorMemory + "|" + cadvisorStart
	}
	if q.IncludeIO {
		names = cadvisorDiskRead + "|" + cadvisorDiskWrite + "|" + cadvisorNetworkRx + "|" + cadvisorNetworkTx + "|" + cadvisorSandboxStart
	}
	selector := `{__name__=~"` + names + `",cluster_id=` + strconv.Quote(q.ClusterID) +
		`,pod_uid=~"` + strings.Join(q.PodUIDs, "|") + `"}`
	return url.Values{
		"match[]": {selector}, "start": {q.Start.UTC().Format(time.RFC3339Nano)}, "end": {q.End.UTC().Format(time.RFC3339Nano)},
	}, true
}
