// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestOperationReadChecksRegistrationReceipt(t *testing.T) {
	const receipt = `{"@type":"` + registrationReceiptType + `","address":` + testAddress +
		`,"committedAt":"2026-11-28T00:00:00Z","result":"confirmed"}`
	const actor = `"createdBy":"usr-test","principalId":"usr-test","principalType":"user","description":"untrusted",`
	body := "{" + actor + envelope(receipt)[1:]
	for _, test := range []struct {
		name, response string
		success        bool
	}{
		{"confirmed", body, true},
		{"already confirmed", strings.Replace(body, `"confirmed"`, `"already_confirmed"`, 1), true},
		{"no actor", envelope(receipt), false},
		{"wrong creator", strings.Replace(body, "usr-test", "usr-other", 1), false},
		{"invalid address", strings.Replace(body, testEnv, "invalid", 1), false},
		{"pending", strings.Replace(body, `"confirmed"`, `"pending"`, 1), false},
		{"different time", strings.Replace(body, `"committedAt":"2026-11-28`, `"committedAt":"2026-11-29`, 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/operations/"+testOperation {
					t.Error("unexpected request")
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, test.response)
			})
			defer c.CloseIdleConnections()
			op, _, err := c.GetOperation(t.Context(), testOperation)
			if (err == nil) != test.success || (op != nil) != test.success ||
				(test.success && op.GetDescription() != "Confirm resource registration") {
				t.Fatal("operation did not validate and normalize the registration receipt")
			}
		})
	}
}
