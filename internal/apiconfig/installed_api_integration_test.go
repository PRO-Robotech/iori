//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstalledAPIBinary(t *testing.T) {
	binary := os.Getenv("IORI_API_TEST_BINARY")
	if binary == "" {
		t.Skip("requires a built iori-api in IORI_API_TEST_BINARY")
	}
	raw, err := os.ReadFile(writeInstalledFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]any
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	runtime := fixture["runtime"].(map[string]any)
	platform := fixture["platform"].(map[string]any)
	vault := platform["vault"].(map[string]any)
	wal := platform["wal"].(map[string]any)["owner"].(map[string]any)
	wal["origin"] = "https://127.0.0.1:1"
	directory := protectedFixtureDir(t)
	fixture["database"] = installedAPITestDatabase(t, directory)
	ca, key := writeTLSFiles(t, directory)
	server := effectTestCertificate(t, directory, ca, key, "api-server", "spiffe://test/api", x509.ExtKeyUsageServerAuth, 2)
	controller := effectTestCertificate(t, directory, ca, key, "controller", "spiffe://test/controller-1", x509.ExtKeyUsageClientAuth, 3)
	registration := effectTestCertificate(t, directory, ca, key, "registration", "spiffe://test/iori-registration", x509.ExtKeyUsageClientAuth, 4)
	exchange := effectTestCertificate(t, directory, ca, key, "exchange", vault["caller"].(string), x509.ExtKeyUsageClientAuth, 5)
	publicListener, privateListener, opsListener := effectTestListener(t), effectTestListener(t), effectTestListener(t)
	public, private, ops := publicListener.Addr().String(), privateListener.Addr().String(), opsListener.Addr().String()
	fixture["public"] = HTTPSListener{Address: public, CertificateFile: server.CertificateFile, KeyFile: server.KeyFile}
	fixture["private"] = ControllerListener{Address: private, CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: ca}
	fixture["ops"] = OpsListener{Address: ops}
	// A complete descriptor here is a synthetic wire fixture. No authority is
	// consulted by the successful listener and rejected admission probes.
	descriptor := installedAPITestDescriptor(t, "ExchangeVaultGrant")
	hash := sha256.Sum256(descriptor)
	profile := &KanameAuthorities{
		SourceRevision: strings.Repeat("1", 40), DescriptorSHA256: hex.EncodeToString(hash[:]),
		DescriptorFile: writeFile(t, directory, "kaname-api.pb", descriptor, 0400),
		Registration:   KanameScopedPeer{Address: "127.0.0.1:1", PeerURI: "spiffe://test/kaname/iam", TLS: registration},
		VaultExchange:  KanameScopedPeer{Address: "127.0.0.1:1", PeerURI: "spiffe://test/kaname/iam", TLS: exchange},
	}
	configPath := func(name string, profile *KanameAuthorities) string {
		t.Helper()
		if profile == nil {
			delete(runtime, "kanameAuthorities")
		} else {
			runtime["kanameAuthorities"] = profile
		}
		document, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		return writeFile(t, directory, name, document, 0600)
	}
	for _, probe := range []struct {
		name string
		edit func(*KanameAuthorities) *KanameAuthorities
		args []string
		want string
	}{
		{"missing-profile", func(*KanameAuthorities) *KanameAuthorities { return nil }, nil, "kanameAuthorities is required"},
		{"wrong-pin", func(p *KanameAuthorities) *KanameAuthorities {
			p.DescriptorSHA256 = strings.Repeat("0", 64)
			return p
		}, nil, "SHA-256 differs"},
		{"wrong-exchange-client", func(p *KanameAuthorities) *KanameAuthorities {
			p.VaultExchange.TLS = registration
			return p
		}, nil, "must match platform.vault.caller"},
		{"shared-client", func(p *KanameAuthorities) *KanameAuthorities {
			p.Registration.TLS = exchange
			return p
		}, nil, "require distinct client identities"},
		{"kubernetes-listener-mismatch", func(p *KanameAuthorities) *KanameAuthorities { return p },
			[]string{"--kubernetes"}, "Kubernetes API public must listen on all Pod addresses on port 8443"},
	} {
		t.Run(probe.name, func(t *testing.T) {
			copy := *profile
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			args := append([]string{"--config", configPath(probe.name+".json", probe.edit(&copy))}, probe.args...)
			installedAPITestRejects(t, exec.CommandContext(ctx, binary, args...), probe.want)
		})
	}
	for _, listener := range []io.Closer{publicListener, privateListener, opsListener} {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
	stopLogin := installedAPITestStart(t, binary, configPath("iori-api.json", profile), ops)

	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	trust := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	transport := &http.Transport{TLSClientConfig: trust}
	t.Cleanup(transport.CloseIdleConnections)
	https := &http.Client{Transport: transport, Timeout: time.Second}
	const envRoute = "/iori/v1/environments/ien-00000000000000001"
	if response := installedAPITestGET(t, https, "https://"+public+envRoute, http.StatusUnauthorized); response.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("public HTTPS omitted its authentication challenge")
	}
	installedAPITestGET(t, https, "https://"+public+"/readyz", http.StatusNotFound)
	opsClient := &http.Client{Timeout: 2 * time.Second}
	installedAPITestGET(t, opsClient, "http://"+ops+envRoute, http.StatusNotFound)
	if response := installedAPITestGET(t, opsClient, "http://"+ops+"/readyz", http.StatusServiceUnavailable); response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("readiness served a cacheable result with no WAL authority")
	}
	controllerTrust, err := controller.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, probe := range []struct {
		name  string
		trust *tls.Config
		want  codes.Code
	}{
		{"private requires mTLS", trust, codes.Unavailable},
		{"private also requires a bearer", controllerTrust, codes.Unauthenticated},
	} {
		t.Run(probe.name, func(t *testing.T) {
			conn, err := grpc.NewClient("passthrough:///"+private, grpc.WithTransportCredentials(credentials.NewTLS(probe.trust)))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err = ioriv1.NewInternalControllerServiceClient(conn).ListTargets(ctx, &ioriv1.ListTargetsRequest{})
			if status.Code(err) != probe.want {
				t.Fatalf("ListTargets returned %v, want %s", err, probe.want)
			}
		})
	}
	stopLogin()

	vault["authMode"] = "kaname-jwt"
	delete(vault, "tokenTtlSeconds")
	delete(vault, "tokenExplicitMaxTtlSeconds")
	t.Run("direct-without-issuer-pin", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		process := exec.CommandContext(ctx, binary, "--config", configPath("direct-unpinned.json", profile))
		installedAPITestRejects(t, process, "vaultIssuerMethod is required")
	})
	direct := *profile
	direct.VaultIssuerMethod = "kaname.cloud.iam.v1.InternalIAMService.IssueScopedCredential"
	descriptor = installedAPITestDescriptor(t, "IssueScopedCredential")
	hash = sha256.Sum256(descriptor)
	direct.DescriptorSHA256 = hex.EncodeToString(hash[:])
	direct.DescriptorFile = writeFile(t, directory, "kaname-direct.pb", descriptor, 0400)
	t.Run("direct-with-login-mount", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		process := exec.CommandContext(ctx, binary, "--config", configPath("direct-mixed.json", &direct))
		installedAPITestRejects(t, process, "configure Vault profile: configure Vault endpoint")
	})
	delete(vault, "jwtMount")
	t.Run("direct-kaname-jwt", func(t *testing.T) {
		stopDirect := installedAPITestStart(t, binary, configPath("direct.json", &direct), ops)
		installedAPITestGET(t, https, "https://"+public+envRoute, http.StatusUnauthorized)
		installedAPITestGET(t, opsClient, "http://"+ops+"/readyz", http.StatusServiceUnavailable)
		stopDirect()
	})
}

func installedAPITestRejects(t *testing.T, process *exec.Cmd, want string) {
	t.Helper()
	result, err := process.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 1 || !strings.Contains(string(result), want) {
		t.Fatalf("startup result = %v, %s", err, result)
	}
}

func installedAPITestStart(t *testing.T, binary, configPath, ops string) func() {
	t.Helper()
	var startupLog bytes.Buffer
	process := exec.CommandContext(t.Context(), binary, "--config", configPath)
	process.Stderr = &startupLog
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = process.Process.Kill()
		<-done
	})
	installedAPITestWait(t, "http://"+ops+"/livez", done, &startupLog)
	return func() {
		t.Helper()
		if err := process.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("SIGTERM exit: %v, %s", err, &startupLog)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("did not finish the installed API shutdown")
		}
	}
}

func installedAPITestWait(t *testing.T, endpoint string, done <-chan error, log *bytes.Buffer) {
	t.Helper()
	client := &http.Client{Timeout: 200 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		resp, err := client.Get(endpoint)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case err := <-done:
			t.Fatalf("installed API exited before startup: %v, %s", err, log)
		case <-ctx.Done():
			t.Fatal("installed API did not start")
		case <-tick.C:
		}
	}
}

func installedAPITestGET(t *testing.T, client *http.Client, endpoint string, code int) *http.Response {
	t.Helper()
	resp, err := client.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != code {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		t.Fatalf("GET %s returned %d, expected %d: %q", endpoint, resp.StatusCode, code, body)
	}
	return resp
}

func installedAPITestDatabase(t *testing.T, directory string) Database {
	t.Helper()
	socket, ca, port := os.Getenv("IORI_DL01_SOCKET"), os.Getenv("IORI_EFFECT_OWNER_PG_CA"), os.Getenv("IORI_EFFECT_OWNER_PG_PORT")
	if socket == "" || ca == "" || port == "" || !filepath.IsAbs(socket) {
		t.Skip("requires the isolated PostgreSQL 18 fixture with loopback TLS")
	}
	adminDSN := fmt.Sprintf("host=%s port=%s user=iori_dl01_admin dbname=postgres sslmode=disable", socket, port)
	admin, err := pgxpool.New(t.Context(), adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var isolated bool
	if err := admin.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND current_setting('listen_addresses') = '127.0.0.1' AND current_setting('ssl') = 'on'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	if err := store.Migrate(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), "CREATE ROLE iori_api_binary_login LOGIN IN ROLE iori_runtime"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP ROLE iori_api_binary_login"); err != nil {
			t.Error(err)
		}
	})
	dsn := fmt.Sprintf("host=127.0.0.1 port=%s dbname=postgres user=iori_api_binary_login sslmode=verify-full", port)
	return Database{DSNFile: writeFile(t, directory, "api-dsn", []byte(dsn), 0400), CAFile: ca}
}

func installedAPITestDescriptor(t *testing.T, issuerMethod string) []byte {
	t.Helper()
	const pkg = "kaname.cloud.iam.v1"
	field := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(number), Type: kind.Enum()}
	}
	ref := func(name string, number int32, kind descriptorpb.FieldDescriptorProto_Type, target string) *descriptorpb.FieldDescriptorProto {
		f := field(name, number, kind)
		f.TypeName = proto.String(target)
		return f
	}
	str, msg, raw := descriptorpb.FieldDescriptorProto_TYPE_STRING, descriptorpb.FieldDescriptorProto_TYPE_MESSAGE, descriptorpb.FieldDescriptorProto_TYPE_BYTES
	enum := descriptorpb.FieldDescriptorProto_TYPE_ENUM
	message := func(name string, fields ...*descriptorpb.FieldDescriptorProto) *descriptorpb.DescriptorProto {
		return &descriptorpb.DescriptorProto{Name: proto.String(name), Field: fields}
	}
	common := func() []*descriptorpb.FieldDescriptorProto {
		ancestors := field("ancestors", 4, str)
		ancestors.Label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
		return []*descriptorpb.FieldDescriptorProto{
			field("object", 1, str), field("account_id", 2, str), field("project_id", 3, str), ancestors,
			ref("source_version", 5, msg, ".google.protobuf.Timestamp"),
			field("model_revision", 6, descriptorpb.FieldDescriptorProto_TYPE_INT64), field("model_digest", 7, str),
		}
	}
	method := func(name string) *descriptorpb.MethodDescriptorProto {
		return &descriptorpb.MethodDescriptorProto{
			Name: proto.String(name), InputType: proto.String("." + pkg + "." + name + "Request"),
			OutputType: proto.String("." + pkg + "." + name + "Response"),
		}
	}
	outcome := &descriptorpb.EnumDescriptorProto{Name: proto.String("RegistrationOutcome")}
	for index, name := range []string{"UNSPECIFIED", "CONFIRMED", "NEVER_REGISTERED", "MISSING_OR_MISMATCH", "UNAVAILABLE", "PERMISSION_DENIED"} {
		outcome.Value = append(outcome.Value, &descriptorpb.EnumValueDescriptorProto{Name: proto.String("REGISTRATION_OUTCOME_" + name), Number: proto.Int32(int32(index))})
	}
	timestamp := protodesc.ToFileDescriptorProto(timestamppb.File_google_protobuf_timestamp_proto)
	descriptor := &descriptorpb.FileDescriptorProto{
		Name: proto.String("api_start_test.proto"), Package: proto.String(pkg), Syntax: proto.String("proto3"), Dependency: []string{timestamp.GetName()},
		EnumType: []*descriptorpb.EnumDescriptorProto{outcome},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("InternalIAMService"),
			Method: []*descriptorpb.MethodDescriptorProto{method("CheckRegistration"), method(issuerMethod)}}},
		MessageType: []*descriptorpb.DescriptorProto{
			message("CheckRegistrationRequest", append(common(), field("trace_id", 8, str))...),
			message("CheckRegistrationResponse", ref("outcome", 1, enum, "."+pkg+".RegistrationOutcome"), ref("snapshot", 2, msg, "."+pkg+".Snapshot")),
			message("Snapshot", append(common(), ref("observed_at", 8, msg, ".google.protobuf.Timestamp"),
				field("active", 9, descriptorpb.FieldDescriptorProto_TYPE_BOOL), field("history_complete", 10, descriptorpb.FieldDescriptorProto_TYPE_BOOL))...),
			message(issuerMethod+"Request", field("access_token", 1, raw), field("iori_metadata_jws", 2, raw), field("vault_role_jws", 3, raw)),
			message(issuerMethod+"Response", field("grant_jwt", 1, str), ref("expires_at", 2, msg, ".google.protobuf.Timestamp")),
		},
	}
	encoded, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{timestamp, descriptor}})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
