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
	"io"
	"net/http"
	"net/url"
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
	"github.com/PRO-Robotech/iori/internal/walauthority"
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
	database := installedAPITestDatabase(t, directory, binary)
	fixture["database"] = database.config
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
	t.Run("direct-without-issuer-pin", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		process := exec.CommandContext(ctx, binary, "--config", configPath("direct-unpinned.json", profile))
		installedAPITestRejects(t, process, "vaultIssuerMethod is required")
	})
	t.Run("direct-kaname-jwt", func(t *testing.T) {
		stopDirect := installedAPITestStart(t, binary, configPath("direct.json", &direct), ops)
		installedAPITestGET(t, https, "https://"+public+envRoute, http.StatusUnauthorized)
		installedAPITestGET(t, opsClient, "http://"+ops+"/readyz", http.StatusServiceUnavailable)
		stopDirect()
	})
	t.Run("wal-contract-readiness", func(t *testing.T) {
		owner := installedAPITestWAL(t, directory, ca, key, database)
		platform["wal"] = map[string]any{"owner": owner, "timeout": "1s", "profile": walauthority.ProfileKindSingleNode}
		stop := installedAPITestStart(t, binary, configPath("wal.json", &direct), ops)
		endpoint := "http://" + ops + "/readyz"
		installedAPITestReadiness(t, opsClient, endpoint, http.StatusOK, "ready")
		if _, err := database.migrator.Exec(t.Context(), `REVOKE SELECT ON iori_api_readiness.schema_migrations FROM iori_wal_observer`); err != nil {
			t.Fatal(err)
		}
		installedAPITestReadiness(t, opsClient, endpoint, http.StatusServiceUnavailable, "not_ready")
		if _, err := database.migrator.Exec(t.Context(), `GRANT SELECT ON iori_api_readiness.schema_migrations TO iori_wal_observer`); err != nil {
			t.Fatal(err)
		}
		installedAPITestReadiness(t, opsClient, endpoint, http.StatusOK, "ready")
		stop()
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

func installedAPITestReadiness(t *testing.T, client *http.Client, endpoint string, code int, state string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("waiting for readiness status %d: %v", code, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == code {
			var result struct {
				Status         string `json:"status"`
				MutationsReady *bool  `json:"mutationsReady"`
			}
			if err := json.Unmarshal(body, &result); err != nil || result.Status != state ||
				result.MutationsReady == nil || *result.MutationsReady || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected readiness response %d: %q", resp.StatusCode, body)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("readiness status %d, want %d: %q", resp.StatusCode, code, body)
		case <-tick.C:
		}
	}
}

type installedAPIPostgres struct {
	config   Database
	primary  store.Primary
	migrator *pgxpool.Pool
	observer *pgxpool.Pool
}

func installedAPITestDatabase(t *testing.T, directory, binary string) installedAPIPostgres {
	t.Helper()
	socket, ca, port := os.Getenv("IORI_DL01_SOCKET"), os.Getenv("IORI_EFFECT_OWNER_PG_CA"), os.Getenv("IORI_EFFECT_OWNER_PG_PORT")
	certDir := os.Getenv("IORI_API_TEST_PG_TLS_DIR")
	if !filepath.IsAbs(socket) || !filepath.IsAbs(ca) || !filepath.IsAbs(certDir) || port == "" {
		t.Fatal("run the installed API binary check with scripts/test-dl01.sh and its PostgreSQL TLS fixture")
	}
	localDSN := func(name, login string) string {
		params := url.Values{"host": {socket}, "port": {port}, "user": {login}, "sslmode": {"disable"}}
		return "postgresql:///" + name + "?" + params.Encode()
	}
	admin, err := pgxpool.New(t.Context(), localDSN("postgres", "iori_dl01_admin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var isolated bool
	if err := admin.QueryRow(t.Context(), `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND current_setting('listen_addresses') = '127.0.0.1' AND current_setting('ssl') = 'on'
		AND current_setting('synchronous_standby_names') = 'iori_api_test_standby'
		AND current_setting('synchronous_commit') = 'local'
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	for _, object := range []struct{ create, drop string }{
		{`CREATE ROLE iori_api LOGIN`, `DROP ROLE iori_api`},
		{`CREATE ROLE iori_wal_observer LOGIN`, `DROP ROLE iori_wal_observer`},
		{`CREATE DATABASE iori`, `DROP DATABASE iori`},
	} {
		if _, err := admin.Exec(t.Context(), object.create); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := admin.Exec(ctx, object.drop); err != nil {
				t.Error(err)
			}
		})
	}
	migratorDSN := localDSN("iori", "iori_dl01_admin")
	migration := writeFile(t, directory, "migration.dsn", []byte(migratorDSN), 0400)
	process := exec.CommandContext(t.Context(), binary, "migrate", "--dsn-file", migration, "--timeout", "30s")
	if result, err := process.CombinedOutput(); err != nil {
		t.Fatalf("installed API migration: %v, %s", err, result)
	}
	if _, err := admin.Exec(t.Context(), `GRANT iori_runtime TO iori_api`); err != nil {
		t.Fatal(err)
	}
	migrator, err := pgxpool.New(t.Context(), migratorDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(migrator.Close)
	observer, err := pgxpool.New(t.Context(), localDSN("iori", "iori_wal_observer"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)
	params := url.Values{
		"sslmode": {"verify-full"}, "sslcert": {filepath.Join(certDir, "iori_api.crt")}, "sslkey": {filepath.Join(certDir, "iori_api.key")},
	}
	dsn := "postgresql://iori_api@127.0.0.1:" + port + "/iori?" + params.Encode()
	database := Database{DSNFile: writeFile(t, directory, "api-dsn", []byte(dsn), 0400), CAFile: ca}
	config, err := database.Load()
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	var primary store.Primary
	var certificateVerified bool
	err = runtime.QueryRow(t.Context(), `SELECT pg_catalog.current_setting('cluster_name'), ctl.system_identifier::text,
		left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()), 8), pg_catalog.host(pg_catalog.inet_server_addr()),
		pg_catalog.pg_is_in_recovery(), pg_catalog.current_setting('synchronous_standby_names'),
		pg_catalog.current_setting('fsync')::boolean, pg_catalog.current_setting('full_page_writes')::boolean,
		pg_catalog.current_database() = 'iori' AND current_user = 'iori_api' AND ssl
			AND COALESCE(client_dn IN ('CN=iori_api', '/CN=iori_api'), false)
		FROM pg_catalog.pg_control_system() AS ctl
		JOIN pg_catalog.pg_stat_ssl AS transport ON transport.pid = pg_catalog.pg_backend_pid()`).Scan(
		&primary.NodeName, &primary.SystemIdentifier, &primary.Timeline, &primary.ServerAddress, &primary.Recovery,
		&primary.SynchronousStandbyNames, &primary.FSYNC, &primary.FullPageWrites, &certificateVerified)
	if err != nil || !certificateVerified {
		t.Fatalf("installed API PostgreSQL certificate login: %v (verified=%v)", err, certificateVerified)
	}
	return installedAPIPostgres{config: database, primary: primary, migrator: migrator, observer: observer}
}

type installedAPIWALObservation struct {
	primary  store.Primary
	observer *pgxpool.Pool
}

func (f installedAPIWALObservation) CurrentAdmission(ctx context.Context, id string) (walauthority.Admission, error) {
	return walauthority.Admission{InstallationID: id, Revision: 1, Generation: 1, Active: true,
		Profile: walauthority.ProfileKindSingleNode, Primary: f.primary, PrimaryPeerIdentity: "test-primary",
		Standby: walauthority.StandbyAdmission{ApplicationName: "iori_api_test_standby", Channel: "iori_api_test_standby", PeerIdentity: "test-standby"}}, ctx.Err()
}

func (f installedAPIWALObservation) ObserveStreams(ctx context.Context, a walauthority.Admission) ([]walauthority.StreamObservation, error) {
	stamp := time.Now()
	// Keep the simulated standby behind the actual primary. The API can be
	// ready for reads only after the observer verifies the real catalog grant.
	sample := walauthority.StreamObservation{ObservedAt: stamp, Generation: a.Generation, Primary: a.Primary,
		PrimaryPeerIdentity: a.PrimaryPeerIdentity, StandbyPeerIdentity: a.Standby.PeerIdentity,
		ApplicationName: a.Standby.ApplicationName, Channel: a.Standby.Channel, SystemIdentifier: a.Primary.SystemIdentifier,
		Timeline: a.Primary.Timeline, FlushLSN: "0/1"}
	if database, login, err := store.ObserveAPIRuntimeGrants(ctx, f.observer); err == nil {
		sample.Grants[0] = walauthority.DatabaseGrant{Contract: store.ContractAPIRuntime, DatabaseOID: database, LoginOID: login, ObservedAt: stamp}
	}
	return []walauthority.StreamObservation{sample}, ctx.Err()
}

func installedAPITestWAL(t *testing.T, directory, ca, key string, database installedAPIPostgres) ReadOwner {
	t.Helper()
	const serverURI = "spiffe://test/wal"
	const apiURI = "spiffe://test/iori-api-wal"
	serving := effectTestCertificate(t, directory, ca, key, "wal-server", serverURI, x509.ExtKeyUsageServerAuth, 6)
	caller := effectTestCertificate(t, directory, ca, key, "wal-client", apiURI, x509.ExtKeyUsageClientAuth, 7)
	tlsConfig, err := serving.Load()
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig.ClientCAs = tlsConfig.RootCAs
	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	observations := installedAPIWALObservation{primary: database.primary, observer: database.observer}
	handler, release, err := walauthority.NewManagedOwner(t.Context(), walauthority.OwnerConfig{
		InstallationID: "test", Profile: walauthority.ProfileKindSingleNode, CallerURI: apiURI, Timeout: time.Second,
	}, observations, observations, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	listener := effectTestListener(t)
	effectTestServe(t, &http.Server{Handler: handler, TLSConfig: tlsConfig, ReadHeaderTimeout: time.Second, ReadTimeout: time.Second}, listener)
	return ReadOwner{Origin: "https://" + listener.Addr().String(), PeerURI: serverURI, TLS: caller}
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
