// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const auditTestEnv = "ien-0123456789abcdefg"

func TestAuditListUsesPrimaryProfileAndPaginates(t *testing.T) {
	const cursor = "v1.key.audit-fixture-cursor"
	const path = "/iori/v1/environments/" + auditTestEnv + "/auditEvents"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength != 0 || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
			t.Error("audit list did not use an ordinary GET with the primary credential")
		}
		switch r.URL.RequestURI() {
		case path + "?pageSize=1":
			fmt.Fprint(w, `{"auditEvents":[{"eventId":"11111111-1111-4111-8111-111111111111",`+
				`"requestId":"22222222-2222-4222-8222-222222222222","eventAt":"2026-12-16T20:00:00.123Z",`+
				`"subjectId":"user","clientId":"cli","action":"ReadSecretValue","outcome":"read",`+
				`"address":{"environmentId":"`+auditTestEnv+`","applicationId":"iap-0123456789abcdefg",`+
				`"projectId":"project","accountId":"account"}}],"nextPageToken":"`+cursor+`"}`)
		case path + "?pageSize=1&pageToken=" + cursor:
			fmt.Fprint(w, `{"auditEvents":[]}`)
		default:
			t.Errorf("unexpected audit request %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	var output, diagnostics bytes.Buffer
	args := []string{"audit", "list", "--env", "env/" + auditTestEnv, "--page-size", "1", "--profile", "fixture"}
	if code := run(t.Context(), args, &output, &diagnostics); code != 0 || diagnostics.Len() != 0 {
		t.Fatalf("audit list exited %d, diagnostics %s", code, &diagnostics)
	}
	var firstPage struct {
		AuditEvents   []struct{ Action string }
		NextPageToken string
	}
	if err := json.Unmarshal(output.Bytes(), &firstPage); err != nil || len(firstPage.AuditEvents) != 1 ||
		firstPage.AuditEvents[0].Action != "ReadSecretValue" || firstPage.NextPageToken != cursor ||
		strings.Contains(output.String(), `"operationId"`) {
		t.Fatalf("unexpected first audit page %s", &output)
	}
	output.Reset()
	var finalPage map[string]json.RawMessage
	if code := run(t.Context(), append(args, "--page-token", firstPage.NextPageToken), &output, &diagnostics); code != 0 ||
		diagnostics.Len() != 0 || json.Unmarshal(output.Bytes(), &finalPage) != nil ||
		len(finalPage) != 1 || string(finalPage["auditEvents"]) != "[]" {
		t.Fatalf("audit continuation exited %d, output %s, diagnostics %s", code, &output, &diagnostics)
	}
}

func TestAuditListRejectsInvalidInputAndHonorsServerDenials(t *testing.T) {
	const requestID = "22222222-2222-4222-8222-222222222222"
	const untrusted = "untrusted-error-details"
	denials := []struct {
		status, rpcCode, exit int
		reason                string
	}{
		{http.StatusUnauthorized, 16, 3, "AUTHN_REQUIRED"},
		{http.StatusForbidden, 7, 4, "FORBIDDEN_ACTION"},
		{http.StatusNotFound, 5, 5, "TARGET_NOT_FOUND"},
		{http.StatusBadRequest, 3, 2, "INVALID_CURSOR"},
	}
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(denials) {
			t.Error("audit list made an unexpected request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		denial := denials[i]
		w.Header().Set("X-Request-Id", requestID)
		w.WriteHeader(denial.status)
		fmt.Fprintf(w, `{"code":%d,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":%q,"reason":%q}]}`,
			denial.rpcCode, untrusted, apierror.Domain, denial.reason)
	}))
	args := []string{"audit", "list", "--env", auditTestEnv}
	for _, invalid := range [][]string{
		{"audit", "list"},
		{"audit", "list", "--env", "other/environment"},
		{"audit", "delete", "--env", auditTestEnv},
		append(args, "--page-size", "101"),
		append(args, "--page-token="),
		append(args, "--page-token", "v1.key.cursor&url=untrusted"),
		append(args, "--output", "text"),
	} {
		var output, diagnostics bytes.Buffer
		if code := run(t.Context(), invalid, &output, &diagnostics); code != 2 || output.Len() != 0 ||
			diagnostics.Len() == 0 || calls.Load() != 0 {
			t.Fatalf("invalid audit request exited %d, stdout %q, stderr %q", code, &output, &diagnostics)
		}
	}
	for _, denial := range denials {
		t.Run(denial.reason, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			code := run(t.Context(), append(args, "--page-token", "v1.key.audit-denial-cursor"), &output, &diagnostics)
			if code != denial.exit || output.Len() != 0 || !strings.Contains(diagnostics.String(), denial.reason) ||
				!strings.Contains(diagnostics.String(), requestID) || strings.Contains(diagnostics.String(), untrusted) {
				t.Fatalf("audit rejection exited %d, stdout %q, stderr %q", code, &output, &diagnostics)
			}
		})
	}
	if calls.Load() != int32(len(denials)) {
		t.Fatalf("audit list made %d requests", calls.Load())
	}
}
