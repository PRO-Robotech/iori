// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

// The subset emitted by the pinned, idle Kind kube-apiserver. No requests
// have hit any of the dedicated CREATE collections in this sample.
const kindAuditIdle = `# TYPE apiserver_audit_event_total counter
apiserver_audit_event_total 0
# TYPE apiserver_audit_level_total counter
apiserver_audit_level_total{level="None"} 4.456152e+06
# TYPE apiserver_audit_requests_rejected_total counter
apiserver_audit_requests_rejected_total 0
# TYPE kubernetes_build_info gauge
kubernetes_build_info{build_date="2026-08-26T10:44:25Z",compiler="gc",git_commit="f54c212e3a2f75d674b717a9b29052b20b60aefc",git_tree_state="clean",git_version="v1.37.0",go_version="go1.26.6",major="1",minor="37",platform="linux/amd64"} 1
# TYPE process_start_time_seconds gauge
process_start_time_seconds 1.79774390269e+09
`

func TestCNPGKindAuditMetrics(t *testing.T) {
	epoch := dbordereffect.CNPGNativeAuditCoverageEpoch{ConfigurationSHA256: [32]byte{5}}
	parse := func(wire string) (dbordereffect.CNPGKindAuditSample, error) {
		return parseCNPGKindAuditMetrics([]byte(wire), epoch)
	}
	baseline, err := parse("# HELP ignored\nother_family_total 9\n" + kindAuditIdle)
	if err != nil || baseline.Epoch != epoch || baseline.Events != 0 || baseline.Requests != 0 || baseline.ProcessStart.UnixMilli() != 1797743902690 {
		t.Fatalf("baseline: %+v %v", baseline, err)
	}
	wire := strings.Replace(kindAuditIdle, cnpgKindAuditEvents+" 0", cnpgKindAuditEvents+" 18", 1) + cnpgKindAuditRequests + " 9\n"
	active, err := parse(wire)
	if err != nil || active.Requests != 9 || active.Events != 18 || active.ProcessStart != baseline.ProcessStart {
		t.Fatalf("active: %+v %v", active, err)
	}
	mixed, err := parse(wire + cnpgKindAuditMetadata + " 2\n")
	if err != nil || mixed.MetadataRequests != 2 || mixed.Requests != 9 {
		t.Fatalf("mixed levels: %+v %v", mixed, err)
	}
	beforeRestart := strings.Replace(wire, "1.79774390269e+09", "1.79774390169e+09", 1)
	other, err := parse(beforeRestart)
	if err != nil || other.ProcessStart != baseline.ProcessStart.Add(-time.Second) {
		t.Fatalf("restart: %v", err)
	}
	for key, change := range map[string]string{
		"bad version":      strings.Replace(wire, "v1.37.0", "v1.37.1", 1),
		"bad commit":       strings.Replace(wire, "f54c212e", "b54c212e", 1),
		"different policy": wire + cnpgKindAuditLevel + `{level="Request"} 2` + "\n",
		"sink error":       wire + `apiserver_audit_error_total{plugin="log"} 1` + "\n",
		"nan":              strings.Replace(wire, "4.456152e+06", "NaN", 1),
		"infinite":         strings.Replace(wire, "1.79774390269e+09", "+Inf", 1),
		"duplicate":        wire + cnpgKindAuditRequests + " 9\n",
		"type":             strings.Replace(wire, "counter", "gauge", 1),
		"negative":         strings.Replace(wire, " 18\n", " -1\n", 1),
		"precision":        strings.Replace(wire, " 9\n", " 9.0\n", 1),
		"wire":             strings.TrimSpace(wire),
		"missing":          strings.Replace(wire, cnpgKindAuditRejected+" 0\n", "", 1),
		"hidden":           strings.Replace(wire, "# TYPE "+cnpgKindAuditEvents+" counter\n", "", 1),
	} {
		if _, err := parse(change); err == nil {
			t.Errorf("accepted %s", key)
		}
	}
}
