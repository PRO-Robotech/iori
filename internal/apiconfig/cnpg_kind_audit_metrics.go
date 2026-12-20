// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	cnpgKindAuditMetricsLimit = 32 << 20
	cnpgKindAuditLevel        = "apiserver_audit_level_total"
	cnpgKindAuditNone         = cnpgKindAuditLevel + `{level="None"}`
	cnpgKindAuditRequests     = cnpgKindAuditLevel + `{level="RequestResponse"}`
	cnpgKindAuditMetadata     = cnpgKindAuditLevel + `{level="Metadata"}`
	cnpgKindAuditEvents       = "apiserver_audit_event_total"
	cnpgKindAuditRejected     = "apiserver_audit_requests_rejected_total"
	cnpgKindAuditStarted      = "process_start_time_seconds"
	cnpgKindAuditBuild        = "kubernetes_build_info"
	cnpgKindAuditBuildSeries  = cnpgKindAuditBuild + `{build_date="2026-08-26T10:44:25Z",compiler="gc",git_commit="f54c212e3a2f75d674b717a9b29052b20b60aefc",git_tree_state="clean",git_version="v1.37.0",go_version="go1.26.6",major="1",minor="37",platform="linux/amd64"}`
)

// The pinned kube-apiserver exposes Prometheus text 0.0.4. The level and
// error vectors are lazy. Each level appears on its first matching request.
// An error series means the sink has already reported a failure.
// The public None counter changes on every scrape and is never compared.
func parseCNPGKindAuditMetrics(raw []byte, epoch dbordereffect.CNPGNativeAuditCoverageEpoch) (dbordereffect.CNPGKindAuditSample, error) {
	var none dbordereffect.CNPGKindAuditSample
	if len(raw) == 0 || len(raw) > cnpgKindAuditMetricsLimit || raw[len(raw)-1] != '\n' {
		return none, dborderowner.ErrDenied
	}
	types := map[string]string{cnpgKindAuditEvents: "counter", cnpgKindAuditLevel: "counter", cnpgKindAuditRejected: "counter", cnpgKindAuditStarted: "gauge", cnpgKindAuditBuild: "gauge"}
	seen := make(map[string]bool, 6)
	result := dbordereffect.CNPGKindAuditSample{Epoch: epoch}
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		row, isType := bytes.CutPrefix(line, []byte("# TYPE "))
		if !bytes.HasPrefix(row, []byte("apiserver_audit_")) && !bytes.HasPrefix(row, []byte(cnpgKindAuditStarted)) && !bytes.HasPrefix(row, []byte(cnpgKindAuditBuild)) {
			continue
		}
		if len(row) > 1024 {
			return none, dborderowner.ErrDenied
		}
		name, value, ok := strings.Cut(string(row), " ")
		if !ok || value == "" {
			return none, dborderowner.ErrDenied
		}
		if isType {
			if types[name] != value {
				return none, dborderowner.ErrDenied
			}
			delete(types, name)
			continue
		}
		if seen[name] {
			return none, dborderowner.ErrDenied
		}
		seen[name] = true
		switch name {
		case cnpgKindAuditBuildSeries:
			if value != "1" {
				return none, dborderowner.ErrDenied
			}
		case cnpgKindAuditStarted, cnpgKindAuditNone:
			n, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n <= 0 || n > 1<<53 || strconv.FormatFloat(n, 'g', -1, 64) != value {
				return none, dborderowner.ErrDenied
			}
			if name == cnpgKindAuditStarted {
				if n > 1<<34 {
					return none, dborderowner.ErrDenied
				}
				sec, frac := math.Modf(n)
				result.ProcessStart = time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC()
			} else if n != math.Trunc(n) {
				return none, dborderowner.ErrDenied
			}
		case cnpgKindAuditEvents, cnpgKindAuditRequests, cnpgKindAuditMetadata, cnpgKindAuditRejected:
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || strconv.FormatUint(n, 10) != value {
				return none, dborderowner.ErrDenied
			}
			switch name {
			case cnpgKindAuditEvents:
				result.Events = n
			case cnpgKindAuditRequests:
				result.Requests = n
			case cnpgKindAuditMetadata:
				result.MetadataRequests = n
			case cnpgKindAuditRejected:
				result.RejectedRequests = n
			}
		default:
			// An unexpected emitting level, a duplicate label set, sink errors,
			// a different apiserver build or plugin are all continuity failures.
			return none, dborderowner.ErrDenied
		}
	}
	if len(types) != 0 || !seen[cnpgKindAuditNone] || !seen[cnpgKindAuditEvents] || !seen[cnpgKindAuditRejected] || !seen[cnpgKindAuditStarted] || !seen[cnpgKindAuditBuildSeries] {
		return none, dborderowner.ErrDenied
	}
	return result, nil
}
