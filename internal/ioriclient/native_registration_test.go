// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	nativeUser   = "user:usr-test"
	nativeBearer = "encoded.header.signature"
	nativeStamp  = "2026-12-15T12:04:05.120040Z"
)

func nativeWrite(t *testing.T, application bool) NativeRegistrationWrite {
	t.Helper()
	address := &ioriv1.EnvironmentAddress{
		AccountId: "acc-test", ProjectId: "prj-test", ApplicationId: testApp, EnvironmentId: testEnv,
	}
	write, err := PrepareNativeRegistration(address, application)
	if err != nil {
		t.Fatal(err)
	}
	return write
}

func TestRegisterChildUsesPinnedBoundary(t *testing.T) {
	for _, tc := range []struct {
		name        string
		application bool
		status      int
		response    string
		code        int
		ambiguous   bool
	}{
		{"application", true, 200, `{"version":"` + nativeStamp + `"}`, 0, false},
		{"environment", false, 200, `{"version":"` + nativeStamp + `"}`, 0, false},
		{"revoked", false, 403, nativeBearer, 4, false},
		{"redirect", true, 307, nativeBearer, 10, true},
		{"unavailable", true, 503, nativeBearer, 10, true},
		{"nanosecond precision", false, 200, `{"version":"2026-12-15T12:04:05.120040001Z"}`, 10, true},
		{"duplicate version", false, 200, `{"version":"` + nativeStamp + `","version":"` + nativeStamp + `"}`, 10, true},
		{"body limit", false, 200, strings.Repeat(" ", maxChildRegistrationReply) + `{"version":"` + nativeStamp + `"}`, 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := `{"resourceType":"iori.environment","resourceId":"` + testEnv + `","parentId":"` + testApp + `","projectId":"prj-test"}`
			if tc.application {
				want = `{"resourceType":"iori.application","resourceId":"` + testApp + `","parentId":"prj-test","projectId":"prj-test"}`
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.RequestURI() != childRegistrationPath {
					t.Error("request escaped the fixed registration endpoint")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				body, err := io.ReadAll(r.Body)
				var compactBody bytes.Buffer
				if err != nil || json.Compact(&compactBody, body) != nil || compactBody.String() != want ||
					r.Header.Get("Authorization") != "Bearer "+nativeBearer ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Idempotency-Key") != "" {
					t.Error("incorrect Kaname registration request")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", testRequest)
				w.Header().Set("Location", "/redirect-target")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.response)
			}))
			t.Cleanup(server.Close)
			config := testConfig(t, server)
			client, err := NewChildRegistrationClient(ChildRegistrationConfig{
				Origin: config.Origin, CAFile: config.CAFile,
				Credentials: func(context.Context) (Credential, error) {
					return Credential{SubjectID: nativeUser, ClientID: "kaname-cli", Bearer: nativeBearer}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)

			write := nativeWrite(t, tc.application)
			_, meta, err := client.RegisterChild(t.Context(), write, "user:another-person")
			if ExitCode(err) != 3 || meta.RequestID != "" {
				t.Fatal("wrong Kaname subject reached the network")
			}
			version, meta, err := client.RegisterChild(t.Context(), write, nativeUser)
			if ExitCode(err) != tc.code || errors.Is(err, ErrAmbiguous) != tc.ambiguous || meta.RequestID != testRequest {
				t.Fatalf("unexpected registration outcome: %v", err)
			}
			if err != nil {
				if !version.IsZero() || strings.Contains(err.Error(), nativeBearer) {
					t.Error("failed registration exposed a version or bearer")
				}
			} else if version != time.Date(2026, 12, 15, 12, 4, 5, 120040000, time.UTC) {
				t.Errorf("changed Kaname version: %s", version)
			}
		})
	}
}

func TestConfirmNativeRegistrationChecksReturnedTarget(t *testing.T) {
	for _, tc := range []struct {
		name        string
		application bool
		wrongTarget bool
	}{
		{"application", true, false},
		{"environment", false, false},
		{"wrong target", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address, path := testAddress, envPath+":confirmRegistration"
			if tc.application {
				address = strings.Replace(address, `,"environmentId":"`+testEnv+`"`, "", 1)
				path = applicationListPath + "/" + testApp + ":confirmRegistration"
			}
			if tc.wrongTarget {
				address = strings.Replace(address, "prj-test", "prj-other", 1)
			}
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.RequestURI() != path ||
					string(body) != `{"kanameSourceVersion":"`+nativeStamp+`"}` ||
					r.Header.Get("Authorization") != "Bearer "+testBearer || r.Header.Get("Idempotency-Key") != testKey {
					t.Error("confirmation request did not use the Iori token, exact version and key")
				}
				receipt := `{"@type":"` + registrationReceiptType + `","committedAt":"2026-11-28T00:00:00Z","address":` +
					address + `,"result":"confirmed"}`
				reply := strings.Replace(envelope(receipt), `"done":true`, `"done":true,"createdBy":"usr-test","principalType":"user","principalId":"usr-test"`, 1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, reply)
			})
			t.Cleanup(client.CloseIdleConnections)
			version, err := time.Parse(time.RFC3339Nano, nativeStamp)
			if err != nil {
				t.Fatal(err)
			}
			write := nativeWrite(t, tc.application)
			if _, _, err := client.ConfirmRegistration(t.Context(), write, version, testKey, "user:other"); ExitCode(err) != 3 {
				t.Fatal("confirmation accepted an Iori credential for another user")
			}
			op, _, err := client.ConfirmRegistration(t.Context(), write, version, testKey, nativeUser)
			if tc.wrongTarget {
				if op != nil || !errors.Is(err, ErrAmbiguous) {
					t.Fatalf("wrong target confirmation returned %v", err)
				}
			} else if err != nil || op.GetId() != testOperation {
				t.Fatalf("unexpected confirmation result: %v", err)
			}
		})
	}
}
