// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type protectedExecutorFunc func(context.Context, ProtectedOperation) (ProtectedResponse, error)

func (f protectedExecutorFunc) Execute(ctx context.Context, op ProtectedOperation) (ProtectedResponse, error) {
	return f(ctx, op)
}

func protectedConfig() Config {
	return Config{
		Endpoint: Endpoint{Origin: "https://vault.example", KVMount: "kv/iori",
			Namespace: "installation/iori", AuthMode: AuthProtectedOAuth},
		Timeout: time.Second,
	}
}

func TestProtectedClientUsesExactOperation(t *testing.T) {
	marker, err := MarkerName(testNonce)
	if err != nil {
		t.Fatal(err)
	}
	target := versionTarget()
	target.Version = 7
	writeAccess := requestAccess(ioriv1.SecretService_Update_FullMethodName, 5, testIntentID)
	refAccess := requestAccess(ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, 0, "")
	readAccess := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
	const relative = testVersionsPath + "/7"
	const prefix = "/v1/kv/iori/"
	subkeys := fmt.Sprintf("{\"data\":{%s,\"subkeys\":{%q:null,\"password\":null}}}", testMetadata, marker)
	readback := fmt.Sprintf("{\"data\":{%s,\"data\":{%q:\"1\",\"password\":\"value\"}}}", testMetadata, marker)
	for _, tc := range []struct {
		purpose Purpose
		op      Operation
		actor   Access
		route   Route
		body    string
		reply   string
		run     func(*testing.T, *Client) error
	}{
		{PurposeWrite, OperationCASCreate, writeAccess, Route{Method: http.MethodPost, Path: prefix + "data/" + relative},
			fmt.Sprintf("{\"options\":{\"cas\":0},\"data\":{%q:\"1\",\"password\":\"value\"}}", marker),
			`{"data":{"version":1,"destroyed":false,"deletion_time":""}}`,
			func(t *testing.T, c *Client) error {
				return c.Write(t.Context(), writeAccess, target, testNonce, map[string]string{"password": "value"})
			}},
		{PurposeRecover, OperationSubkeysRead, writeAccess, Route{http.MethodGet, prefix + "subkeys/" + relative, "version=1"},
			"", subkeys, func(t *testing.T, c *Client) error {
				return c.Confirm(t.Context(), writeAccess, target, testNonce, []string{"password"})
			}},
		{PurposeReference, OperationSubkeysRead, refAccess, Route{http.MethodGet, prefix + "subkeys/" + relative, "version=1"},
			"", subkeys, func(t *testing.T, c *Client) error {
				hasKey, err := c.HasKey(t.Context(), refAccess, target, "password")
				if err == nil && !hasKey {
					t.Error("reference lost the matched key")
				}
				return err
			}},
		{PurposeRead, OperationDataRead, readAccess, Route{http.MethodGet, prefix + "data/" + relative, "version=1"},
			"", readback, func(t *testing.T, c *Client) error {
				values, err := c.Read(t.Context(), readAccess, target)
				if err == nil && (len(values) != 1 || values["password"] != "value") {
					t.Error("read exposed the marker or changed the value")
				}
				return err
			}},
	} {
		t.Run(string(tc.purpose), func(t *testing.T) {
			cfg := protectedConfig()
			calls := 0
			executor := protectedExecutorFunc(func(ctx context.Context, op ProtectedOperation) (ProtectedResponse, error) {
				calls++
				req := op.Request
				deadline, hasDeadline := ctx.Deadline()
				if req.Endpoint != cfg.Endpoint || req.Path != relative || req.Target != target ||
					req.Purpose != tc.purpose || req.Operation != tc.op || req.Access != tc.actor ||
					req.AttemptID == "" || !hasDeadline || !req.Deadline.Equal(deadline) || !req.StartedAt.Before(deadline) {
					t.Fatal("executor received an altered operation envelope")
				}
				route, err := CanonicalRoute(req)
				if err != nil || route != tc.route || string(op.Body) != tc.body || op.ValidateBody() != nil {
					t.Fatal("executor received an altered wire operation")
				}
				return ProtectedResponse{StatusCode: http.StatusOK, Body: []byte(tc.reply)}, nil
			})
			client, err := NewProtected(cfg, executor)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.run(t, client); err != nil || calls != 1 {
				t.Fatalf("operation returned %v with %d executor calls", err, calls)
			}
		})
	}
}

func TestProtectedClientFailsClosed(t *testing.T) {
	cfg := protectedConfig()
	legacy := issuerFunc(func(context.Context, GrantRequest) (Grant, error) {
		t.Fatal("protected mode reached a grant issuer")
		return Grant{}, nil
	})
	if client, err := New(cfg, legacy); err == nil || client != nil {
		t.Fatal("protected mode accepted a grant issuer")
	}
	if client, err := NewProtected(cfg, protectedExecutorFunc(nil)); err == nil || client != nil {
		t.Fatal("protected mode accepted a nil executor")
	}

	readAccess := requestAccess(ioriv1.SecretService_ReadValue_FullMethodName, 0, "")
	for _, tc := range []struct {
		name   string
		status int
		body   string
		err    error
		want   error
	}{
		{name: "guard unavailable", status: http.StatusNotFound, body: `{"errors":[]}`, err: ErrUnavailable, want: ErrUnavailable},
		{name: "guard error cannot assert absence", err: ErrNotFound, want: ErrUnavailable},
		{name: "guard rejection", err: ErrPermissionDenied, want: ErrPermissionDenied},
		{name: "expired credential", err: access.ErrUnauthenticated, want: access.ErrUnauthenticated},
		{name: "authenticated Vault absence", status: http.StatusNotFound, body: `{"errors":[]}`, want: ErrNotFound},
		{name: "unexpected login result", status: http.StatusOK, body: `{"auth":{"client_token":"wrong"}}`, want: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, err := NewProtected(cfg, protectedExecutorFunc(func(context.Context, ProtectedOperation) (ProtectedResponse, error) {
				calls++
				return ProtectedResponse{StatusCode: tc.status, Body: []byte(tc.body)}, tc.err
			}))
			if err != nil {
				t.Fatal(err)
			}
			if values, err := client.Read(t.Context(), readAccess, versionTarget()); err != tc.want || values != nil || calls != 1 {
				t.Fatalf("read returned %v with %d executor calls, want %v", err, calls, tc.want)
			}
		})
	}
}

func TestProtectedOperationRejectsWireChanges(t *testing.T) {
	marker, err := MarkerName(testNonce)
	if err != nil {
		t.Fatal(err)
	}
	target := versionTarget()
	var client Client
	path, err := client.Path(target)
	if err != nil {
		t.Fatal(err)
	}
	req := GrantRequest{Endpoint: protectedConfig().Endpoint, Target: target, Path: path, Purpose: PurposeWrite,
		Operation: OperationCASCreate, MarkerDigest: markerDigest(marker)}
	body := fmt.Sprintf("{\"options\":{\"cas\":0},\"data\":{%q:\"1\",\"key\":\"value\"}}", marker)
	if err := (ProtectedOperation{Request: req, Body: []byte(body)}).ValidateBody(); err != nil {
		t.Fatal(err)
	}
	for _, altered := range []string{
		strings.Replace(body, `"cas":0`, `"cas":1`, 1),
		strings.Replace(body, `"cas":0`, `"cas":0,"cas":0`, 1),
		strings.Replace(body, marker, "_iori_operation_unsafe", 1),
		" " + body,
	} {
		if err := (ProtectedOperation{Request: req, Body: []byte(altered)}).ValidateBody(); err != ErrInvalid {
			t.Fatal("changed CAS body passed validation")
		}
	}
	req.Path += "/other"
	if _, err := CanonicalRoute(req); err != ErrInvalid {
		t.Fatal("changed target path passed validation")
	}
}

func TestValidateProtectedResponse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		operation Operation
		status    int
		body      string
		want      bool
	}{
		{"definitive absence", OperationSubkeysRead, http.StatusNotFound, `{"errors":[]}`, true},
		{"Vault route missing", OperationDataRead, http.StatusNotFound, `{"errors":["unsupported path"]}`, false},
		{"write missing", OperationCASCreate, http.StatusNotFound, `{"errors":[]}`, false},
		{"CAS conflict", OperationCASCreate, http.StatusBadRequest, `{"errors":["check-and-set parameter did not match the current version"]}`, true},
		{"unexpected auth", OperationDataRead, http.StatusOK, `{"auth":{"client_token":"wrong"}}`, false},
		{"malformed success", OperationSubkeysRead, http.StatusOK, `{"data":{}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateProtectedResponse(tc.status, tc.operation, []byte(tc.body)); got != tc.want {
				t.Fatalf("response verdict = %t, want %t", got, tc.want)
			}
		})
	}
}
