// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestValidateSpecSelectsTheVaultCredentialFromTheDeclaration(t *testing.T) {
	denial, err := protojson.Marshal(status.Convert(apierror.Forbidden()).Proto())
	if err != nil {
		t.Fatal(err)
	}
	withBinding := func(kind string) func(*ioriv1.ApplicationSpec) {
		return func(spec *ioriv1.ApplicationSpec) {
			id := "ise-0123456789abcdefg"
			if kind == "config" {
				id = "icf-0123456789abcdefg"
			} else if kind == "database" {
				id = "synthetic-db"
			}
			spec.Components = append(spec.Components, &ioriv1.ComponentSpec{
				ComponentId: "with-binding", Kind: "worker", Image: spec.Components[0].Image,
				Bindings: []*ioriv1.EnvBinding{{Kind: kind, EnvName: "ITEM", Key: "sample",
					Ref: &ioriv1.ExternalRef{Id: id, Version: "1"}}},
			})
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ApplicationSpec)
		want bool
		ok   bool
	}{
		{name: "known worker without bindings", ok: true},
		{name: "known schema two without bindings", edit: func(spec *ioriv1.ApplicationSpec) {
			spec.SchemaVersion = "2"
			spec.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "orders", Class: "postgres-small"}}
		}},
		{name: "plain worker next to secret", edit: withBinding("secret"), want: true},
		{name: "plain worker next to config", edit: withBinding("config"), want: true},
		{name: "plain worker next to database", edit: withBinding("database"), want: true},
		{name: "unrecognized binding", edit: withBinding("future"), want: true},
		{name: "unrecognized schema", edit: func(spec *ioriv1.ApplicationSpec) {
			spec.SchemaVersion = "3"
		}, want: true},
		{name: "malformed worker", edit: func(spec *ioriv1.ApplicationSpec) {
			spec.Components[0].Image = ""
		}, want: true},
		{name: "unknown protobuf field in the declaration", edit: func(spec *ioriv1.ApplicationSpec) {
			spec.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		}, want: true},
		{name: "unknown protobuf field nested inside a component", edit: func(spec *ioriv1.ApplicationSpec) {
			spec.Components[0].Command.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declaration := referenceFreeWorkerSpec()
			if tc.edit != nil {
				tc.edit(declaration)
			}
			expected, err := EncodeSpec(declaration)
			if err != nil {
				t.Fatal(err)
			}
			var requests, vaultFetches atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != environmentsPath+testEnv+":validateSpec" ||
					r.Header.Get("Authorization") != "Bearer "+testBearer {
					t.Error("validation did not use the expected method, path, and primary credential")
				}
				supplement := r.Header.Get(vaultAuthorizationHeader)
				if tc.want && supplement != "Bearer "+testVaultJWT || !tc.want && supplement != "" {
					t.Error("validation sent the wrong supplemental credential")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, expected) {
					t.Error("credential selection modified the declaration")
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.ok {
					_, _ = io.WriteString(w, `{"valid":true,"normalizationVersion":3,"spec":`+string(expected)+`}`)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(denial)
			}))
			t.Cleanup(server.Close)
			config := testConfig(t, server)
			config.VaultCredentials = func(context.Context) (Credential, error) {
				vaultFetches.Add(1)
				return Credential{Bearer: testVaultJWT, SubjectID: "user:usr-test", ClientID: "separate-vault-client"}, nil
			}
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			result, _, err := client.ValidateSpec(t.Context(), testEnv, declaration)
			if tc.ok && (err != nil || !result.GetValid()) {
				t.Fatalf("known declaration without bindings did not validate: %v", err)
			}
			if !tc.ok && (result != nil || ExitCode(err) != 4) {
				t.Fatalf("validation should propagate the ACL refusal, got %v", err)
			}
			var wantFetches int32
			if tc.want {
				wantFetches = 1
			}
			if requests.Load() != 1 || vaultFetches.Load() != wantFetches {
				t.Fatalf("expected one request and %d supplemental credential lookups, got %d and %d",
					wantFetches, requests.Load(), vaultFetches.Load())
			}
		})
	}
}

func TestValidateSpecFailsClosedWhenARequiredCredentialCannotBeVerified(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	t.Cleanup(server.Close)
	signatureFailure := func(context.Context) (Credential, error) {
		return Credential{}, errors.New("synthetic credential signature failed")
	}
	for _, tc := range []struct {
		name    string
		primary bool
	}{
		{name: "primary signature without bindings", primary: true},
		{name: "supplemental signature with a secret binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			declaration := referenceFreeWorkerSpec()
			config := testConfig(t, server)
			if tc.primary {
				config.Credentials = signatureFailure
			} else {
				config.VaultCredentials = signatureFailure
				declaration.Components[0].Bindings = []*ioriv1.EnvBinding{{
					Kind: "secret", EnvName: "ITEM", Key: "sample",
					Ref: &ioriv1.ExternalRef{Id: "ise-0123456789abcdefg", Version: "1"},
				}}
			}
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			result, _, err := client.ValidateSpec(t.Context(), testEnv, declaration)
			if result != nil || ExitCode(err) != 3 || requests.Load() != 0 {
				t.Fatalf("an unverifiable credential must prevent dispatch, got %v", err)
			}
		})
	}
}

func TestReplaceSpecIsIndependentOfStaleVaultLoginOnlyForKnownUnboundRequests(t *testing.T) {
	for _, tc := range []struct {
		name       string
		edit       func(*ioriv1.ReplaceSpecInput)
		needsVault bool
	}{
		{name: "known worker"},
		{name: "unknown request field", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			in.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		}},
		{name: "unknown nested field", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			in.Spec.Components[0].Args.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		}},
		{name: "malformed declaration", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			in.Spec.Components[0].Image = ""
		}},
		{name: "unknown schema", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			in.Spec.SchemaVersion = "9"
		}},
		{name: "another worker with secret", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			other := referenceFreeWorkerSpec().Components[0]
			other.ComponentId = "other"
			other.Bindings = []*ioriv1.EnvBinding{{Kind: "secret", EnvName: "ITEM", Key: "sample", Ref: &ioriv1.ExternalRef{Id: "ise-0123456789abcdefg", Version: "1"}}}
			in.Spec.Components = append(in.Spec.Components, other)
		}},
		{name: "config binding", needsVault: true, edit: func(in *ioriv1.ReplaceSpecInput) {
			in.Spec.Components[0].Bindings = []*ioriv1.EnvBinding{{Kind: "config", EnvName: "CONFIG", Key: "sample", Ref: &ioriv1.ExternalRef{Id: "icf-0123456789abcdefg", Version: "1"}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &ioriv1.ReplaceSpecInput{WritePrecondition: testBase, Spec: referenceFreeWorkerSpec()}
			if tc.edit != nil {
				tc.edit(in)
			}
			expected, err := EncodeReplaceSpec(in)
			if err != nil {
				t.Fatal(err)
			}
			denial, err := protojson.Marshal(status.Convert(apierror.Forbidden()).Proto())
			if err != nil {
				t.Fatal(err)
			}
			var requests, fetches atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(body, expected) || r.Method != http.MethodPost ||
					r.URL.Path != environmentsPath+testEnv+":replaceSpec" || r.Header.Get("Authorization") != "Bearer "+testBearer ||
					len(r.Header.Values(vaultAuthorizationHeader)) != 0 || r.Header.Get("Idempotency-Key") != testKey {
					t.Error("unexpected replacement request or credentials")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(denial)
			}))
			defer server.Close()
			config := testConfig(t, server)
			config.VaultCredentials = func(context.Context) (Credential, error) {
				fetches.Add(1)
				return Credential{}, errors.New("expired optional Vault login")
			}
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			op, _, err := client.ReplaceSpec(t.Context(), &ioriv1.EnvironmentAddress{EnvironmentId: testEnv}, in, testKey)
			wantRequests, wantFetches, wantExit := int32(1), int32(0), 4
			if tc.needsVault {
				wantRequests, wantFetches, wantExit = 0, 1, 3
			}
			if op != nil || requests.Load() != wantRequests || fetches.Load() != wantFetches || ExitCode(err) != wantExit {
				t.Fatalf("got requests=%d lookups=%d exit=%d, want %d, %d, %d", requests.Load(), fetches.Load(), ExitCode(err), wantRequests, wantFetches, wantExit)
			}
		})
	}
}

func referenceFreeWorkerSpec() *ioriv1.ApplicationSpec {
	return &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "worker", Kind: "worker", Image: "registry.example/team/worker@sha256:" + strings.Repeat("a", 64),
		Command: &ioriv1.StringValues{Values: []string{"/bin/sleep"}},
		Args:    &ioriv1.StringValues{Values: []string{"3600"}},
	}}}
}
