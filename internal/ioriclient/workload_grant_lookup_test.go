// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFindWorkloadGrantUsesAnExactReadAndStrictProjection(t *testing.T) {
	const reply = `{"bindingId":"` + workloadGrantFixtureBinding + `"}`
	for _, tc := range []struct {
		name, body       string
		httpStatus, exit int
	}{
		{"exact", reply, 200, 0},
		{"no match", "private", 404, 5},
		{"ambiguous", "private", 409, 6},
		{"denied", "private", 403, 4},
		{"unknown", "private", 503, 1},
		{"duplicate", `{"bindingId":"acb00000000000000002","bindingId":"` + workloadGrantFixtureBinding + `"}`, 200, 1},
		{"extra", `{"actor":"private","bindingId":"` + workloadGrantFixtureBinding + `"}`, 200, 1},
		{"alias", strings.Replace(reply, "bindingId", "BindingID", 1), 200, 1},
		{"trailing", reply + reply, 200, 1},
		{"wrong ID", strings.Replace(reply, "acb", "sva", 1), 200, 1},
		{"oversized", strings.Repeat(" ", 1024) + reply, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			client := workloadGrantTestKaname(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != "/iam/v1/projects/"+workloadGrantFixtureProject+"/ioriGrants" ||
					r.Header.Get("Origin") != "https://"+r.Host || r.ContentLength != 0 || r.Header.Get("Idempotency-Key") != "" {
					t.Error("lookup must be a bodyless authenticated GET")
				}
				selector, ok := ParseWorkloadGrantLookup(workloadGrantFixtureProject, r.URL.RawQuery)
				if !ok || selector.Subject != workloadGrantFixtureSubject || selector.Grant.Subject.GetId() != federationSVA ||
					selector.Grant.Targets[0].GetId() != workloadGrantFixtureSecret {
					t.Error("wrong workload coordinates")
				}
				w.WriteHeader(tc.httpStatus)
				_, _ = io.WriteString(w, tc.body)
			})
			id, err := client.FindWorkloadGrant(t.Context(), workloadGrantFixtureSubject, WorkloadProjectGrant(workloadGrantFixtureProject, federationSVA, "secret", workloadGrantFixtureSecret))
			if reads.Load() != 1 || ExitCode(err) != tc.exit || (tc.exit == 0 && id != workloadGrantFixtureBinding) ||
				tc.exit != 0 && (id != "" || strings.Contains(err.Error(), "private")) {
				t.Fatalf("unexpected binding %q, reads %d, error %v", id, reads.Load(), err)
			}
		})
	}
}

func TestFindWorkloadGrantRejectsUnverifiedScopeBeforeLookup(t *testing.T) {
	client := workloadGrantTestKaname(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid lookup reached Kaname") })
	grant := WorkloadProjectGrant(workloadGrantFixtureProject, federationSVA, "config", workloadGrantFixtureConfig)
	for _, change := range []string{"author", "grant", "service", "scope", "role", "switched user"} {
		actor, candidate := workloadGrantFixtureSubject, grant
		switch change {
		case "author":
			actor = "service_account:" + federationSVA
		case "switched user":
			actor = "user:usr00000000000000002"
		case "grant":
			candidate.Targets = nil
		case "service":
			candidate.Subject = nil
		case "scope":
			candidate.ProjectID = "acc00000000000000001"
		case "role":
			candidate.RoleID = ProjectGrantControllerRole
		}
		if id, err := client.FindWorkloadGrant(t.Context(), actor, candidate); err == nil || id != "" {
			t.Fatal("accepted", change)
		}
	}
}
