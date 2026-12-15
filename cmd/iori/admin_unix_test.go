//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testPeer   = "spiffe://infra.test/iori/maintenance"
	testToken  = "original.operator.bearer"
	testKey    = "close-key-123456789"
	testEnv    = "ien-00000000000000001"
	testIntent = "ior00000000000000001"
	testTicket = "INC-471"
	testReason = "incident_stop"
)

func TestAdminRoutesBothOperatorCommands(t *testing.T) {
	for _, args := range [][]string{
		{"admin", "--help"},
		{"admin", "vault-intent", "close", "--help"},
		{"admin", "database-qualification", "install", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 ||
			!strings.Contains(stdout.String(), "iori admin vault-intent close") ||
			!strings.Contains(stdout.String(), "iori admin database-qualification install") {
			t.Errorf("run(%v) = %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"admin", "database-qualification", "install"}, io.Discard, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "requires --config and --evidence") {
		t.Fatalf("missing qualification input = %d, stderr %q", code, stderr.String())
	}
}

func TestCloseSendsOriginalCredentialAndReturnsTypedReceipt(t *testing.T) {
	receipt := closeReceipt(t, testEnv)
	var calls atomic.Int32
	args := closeCommand(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.String() != closePath ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			!slices.Equal(r.Header.Values("Authorization"), []string{"Bearer " + testToken}) ||
			!slices.Equal(r.Header.Values("Idempotency-Key"), []string{testKey}) {
			t.Error("request did not use the exact maintenance endpoint and credentials")
		}
		raw, err := io.ReadAll(r.Body)
		var body map[string]string
		if err != nil || json.Unmarshal(raw, &body) != nil || len(body) != 4 || body["environmentId"] != testEnv ||
			body["intentId"] != testIntent || body["reason"] != testReason || body["ticketId"] != testTicket {
			t.Error("request body did not carry the exact four allowed fields")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(receipt)
	})
	for range 2 {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
			t.Fatalf("close failed with code %d: %s", code, &stderr)
		}
		var op operation.Operation
		var result ioriv1.VaultIntentCloseReceipt
		if protojson.Unmarshal(stdout.Bytes(), &op) != nil || !op.GetDone() || op.GetResponse().UnmarshalTo(&result) != nil ||
			result.GetAddress().GetEnvironmentId() != testEnv || result.GetVersion() != 9007199254740993 ||
			!strings.Contains(stdout.String(), `"9007199254740993"`) {
			t.Fatal("stdout did not preserve the typed receipt and exact version")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("expected one exchange per invocation, got %d", calls.Load())
	}
}

func TestAdminStreamsCredentialsForOneCommand(t *testing.T) {
	receipt := closeReceipt(t, testEnv)
	var calls atomic.Int32
	args := closeCommand(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("maintenance call did not preserve the operator identity")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(receipt)
	})[1:]
	fileOptions, err := parseVaultIntentCloseOptions(args)
	if err != nil {
		t.Fatal(err)
	}
	material, err := fileOptions.readCredentials(nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(material)
	if err != nil {
		t.Fatal(err)
	}
	streamArgs := append(slices.Clone(args[:len(args)-8]), "--credentials-stdin")
	var stderr bytes.Buffer
	if code := runAdmin(t.Context(), streamArgs, bytes.NewReader(blob), io.Discard, &stderr); code != 0 {
		t.Fatalf("stdin credentials failed with code %d: %s", code, &stderr)
	}
	for _, data := range [][]byte{append(slices.Clone(blob), []byte(` {}`)...), bytes.Repeat([]byte{'x'}, 1<<20+1)} {
		stderr.Reset()
		if code := runAdmin(t.Context(), streamArgs, bytes.NewReader(data), io.Discard, &stderr); code != 3 {
			t.Fatalf("invalid credential stream returned %d: %s", code, &stderr)
		}
	}
	if code := runAdmin(t.Context(), append(slices.Clone(args), "--credentials-stdin"), bytes.NewReader(blob), io.Discard, io.Discard); code != 2 {
		t.Fatalf("mixed credential sources returned %d", code)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected only one authenticated request, got %d", calls.Load())
	}
}

func TestCloseRejectsUnpinnedPeerAndUnprotectedInputs(t *testing.T) {
	args := closeCommand(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected HTTPS request") })
	tokenFile := args[slices.Index(args, "--token-file")+1]
	keyFile := args[slices.Index(args, "--client-key-file")+1]
	write := func(name string, raw []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(protectedTestDirectory(t), name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(protectedTestDirectory(t), "token-link")
	if err := os.Symlink(tokenFile, symlink); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, option, value string
		code                int
	}{
		{"wrong peer", "--peer-uri", testPeer + "-other", 10},
		{"wrong hostname", "--api-url", strings.Replace(args[slices.Index(args, "--api-url")+1], "127.0.0.1", "localhost", 1), 10},
		{"public token", "--token-file", write("readable-token", []byte(testToken), 0644), 3},
		{"symlink token", "--token-file", symlink, 3},
		{"invalid token", "--token-file", write("invalid-token", []byte(testToken+"\r\n\r\n"), 0600), 3},
		{"public key", "--client-key-file", write("readable-key", key, 0644), 2},
		{"inline secret", "--token", testToken, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := slices.Clone(args)
			if i := slices.Index(input, test.option); i >= 0 {
				input[i+1] = test.value
			} else {
				input = append(input, test.option, test.value)
			}
			var stdout, stderr bytes.Buffer
			if got := run(t.Context(), input, &stdout, &stderr); got != test.code || stdout.Len() != 0 ||
				strings.Contains(stderr.String(), testToken) || strings.Contains(stderr.String(), "PRIVATE KEY") {
				t.Fatalf("unexpected result, exit %d, stdout %q, stderr %q", got, &stdout, &stderr)
			}
		})
	}
}

func TestCloseHasBoundedStatusAndReceiptExchange(t *testing.T) {
	good := closeReceipt(t, testEnv)
	wrongTarget := closeReceipt(t, "ien-00000000000000002")
	conflict, err := protojson.Marshal(status.Convert(apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT",
		"untrusted server message", "use_new_key", false)).Proto())
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := protojson.Marshal(status.Convert(apierror.Detail(codes.FailedPrecondition, "OPERATION_TERMINAL",
		"untrusted server message", "reread_target", false)).Proto())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, contentType, hint string
		status, exitCode        int
		body                    []byte
	}{
		{"redirect", "application/json", "same idempotency key", http.StatusTemporaryRedirect, 10, good},
		{"other success", "application/json", "same idempotency key", http.StatusCreated, 10, good},
		{"not JSON", "text/plain", "same idempotency key", http.StatusOK, 10, good},
		{"wrong target", "application/json", "same idempotency key", http.StatusOK, 10, wrongTarget},
		{"oversized", "application/json", "same idempotency key", http.StatusOK, 10, bytes.Repeat([]byte{' '}, maxResponseSize+1)},
		{"conflict", "application/json", "IDEMPOTENCY_CONFLICT", http.StatusConflict, 6, conflict},
		{"terminal", "application/json", "OPERATION_TERMINAL", http.StatusBadRequest, 1, terminal},
		{"wrong conflict status", "application/json", "same idempotency key", http.StatusForbidden, 10, conflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			args := closeCommand(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != closePath {
					t.Error("client followed an unconfigured redirect")
				}
				w.Header().Set("Content-Type", test.contentType)
				if test.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/outside")
				}
				w.WriteHeader(test.status)
				_, _ = w.Write(test.body)
			})
			var stdout, stderr bytes.Buffer
			exit := run(t.Context(), args, &stdout, &stderr)
			if exit != test.exitCode || calls.Load() != 1 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), test.hint) || strings.Contains(stderr.String(), "untrusted server message") {
				t.Fatalf("unexpected result, exit %d, exchanges %d, stderr %q", exit, calls.Load(), &stderr)
			}
		})
	}
}

func closeReceipt(t *testing.T, environment string) []byte {
	t.Helper()
	receipt, err := anypb.New(&ioriv1.VaultIntentCloseReceipt{
		Address:  &ioriv1.EnvironmentAddress{AccountId: "account-a", ProjectId: "project-a", ApplicationId: "iap-00000000000000001", EnvironmentId: environment},
		IntentId: testIntent, Kind: "secret", ItemId: "ise-00000000000000001", Action: "update", Version: 9007199254740993,
		Result: "closed", AuditId: "32837c75-85a9-4d70-8cae-2489fcac09b0", Reason: testReason, TicketId: testTicket,
	})
	if err != nil {
		t.Fatal(err)
	}
	at := timestamppb.New(time.Now().UTC().Truncate(time.Second))
	raw, err := protojson.Marshal(&operation.Operation{
		Id: "ior00000000000000002", Done: true, CreatedAt: at, ModifiedAt: at, CreatedBy: "operator",
		PrincipalId: "operator", PrincipalType: "user", Result: &operation.Operation_Response{Response: receipt},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func closeCommand(t *testing.T, handler http.HandlerFunc) []string {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ca := closeCertificate(t, root, root, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	peer, err := url.Parse(testPeer)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		Certificates: []tls.Certificate{closeCertificate(t, &x509.Certificate{
			SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{peer},
		}, ca.Leaf, ca.PrivateKey)},
	}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	client := closeCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca.Leaf, ca.PrivateKey)
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedTestDirectory(t)
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return []string{
		"admin", "vault-intent", "close", "--env", testEnv, "--intent", testIntent, "--reason", testReason,
		"--ticket", testTicket, "--idempotency-key", testKey, "--api-url", server.URL, "--peer-uri", testPeer,
		"--ca-file", write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]})),
		"--client-cert-file", write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]})),
		"--client-key-file", write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		"--token-file", write("token", []byte(testToken+"\r\n")),
	}
}

func protectedTestDirectory(t *testing.T) string {
	t.Helper()
	// The build slot may use a writable shared TMPDIR for Go build data.
	parent, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(parent, "iori-admin-test.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func closeCertificate(t *testing.T, template, parent *x509.Certificate, issuer any) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer = private
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, public, issuer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, Leaf: leaf, PrivateKey: private}
}
