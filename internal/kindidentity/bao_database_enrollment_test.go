// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestOpenBaoNativeDatabaseEnrollment(t *testing.T) {
	bao, token := startDatabaseEnrollmentBao(t)
	ctx := t.Context()
	anchors, issuerID := nativeDatabaseEnrollmentCA(t, bao, token)
	if err := bao.call(ctx, http.MethodPost, "sys/namespaces/"+dbordereffect.DatabaseEnrollmentParentNamespace, token, []byte(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	input := DatabaseEnrollmentDesired{Scope: dborderowner.Scope{InstallationID: "fixture", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}, Generation: uuid.NewString()}
	names, err := dbordereffect.DatabaseEnrollmentNames(input.Scope, input.Generation)
	if err != nil {
		t.Fatal(err)
	}
	provisionerCertificate, provisionerKey := nativeDatabaseEnrollmentCertificate(t, bao, token, issuerID, names.Provisioner)
	input.Certificates.Provisioner = provisionerCertificate
	for _, observer := range []struct {
		role string
		cert *string
	}{
		{"-auth", &input.Certificates.AuthMountRead}, {"-role", &input.Certificates.RoleRead},
		{"-policy", &input.Certificates.PolicyRead}, {"-lookup", &input.Certificates.AccessorLookup},
		{"-binding", &input.Certificates.BindingMountRead},
	} {
		*observer.cert, _ = nativeDatabaseEnrollmentCertificate(t, bao, token, issuerID, names.Provisioner+observer.role)
	}

	lost := &databaseEnrollmentLostReplies{next: bao.http.Transport, namespace: "/v1/" + names.Namespace + "/",
		create: "/v1/" + databaseEnrollmentNamespacePath(names.Namespace), drop: true}
	withLoss := bao
	withLoss.http = &http.Client{Transport: lost, Timeout: time.Second}
	first, err := withLoss.provisionDatabaseCertificateEnrollment(ctx, token, anchors, input)
	if err != nil || lost.writes < 20 || lost.lost != lost.writes || lost.attempts != lost.writes || len(first.Identities) != 6 || first.Namespace != names.Namespace ||
		first.PrimaryAccessor == first.BindingAccessor || first.AuthMountAccessor == "" || first.OrderPrefix != names.OrderPrefix {
		t.Fatalf("scope enrollment did not recover lost setup replies: %v, %d successful writes, %d lost", err, lost.writes, lost.lost)
	}
	lost.drop = false
	before := lost.attempts
	second, err := withLoss.provisionDatabaseCertificateEnrollment(ctx, token, anchors, input)
	if err != nil || !reflect.DeepEqual(first, second) || lost.attempts != before {
		t.Fatalf("retry attempted to mutate scoped native enrollment: %v, %d additional writes", err, lost.attempts-before)
	}
	different := input
	different.Generation = uuid.NewString()
	otherNames, err := dbordereffect.DatabaseEnrollmentNames(different.Scope, different.Generation)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []struct {
		suffix string
		cert   *string
	}{
		{"", &different.Certificates.Provisioner}, {"-auth", &different.Certificates.AuthMountRead},
		{"-role", &different.Certificates.RoleRead}, {"-policy", &different.Certificates.PolicyRead},
		{"-lookup", &different.Certificates.AccessorLookup}, {"-binding", &different.Certificates.BindingMountRead},
	} {
		*role.cert, _ = nativeDatabaseEnrollmentCertificate(t, bao, token, issuerID, otherNames.Provisioner+role.suffix)
	}
	if _, err := withLoss.provisionDatabaseCertificateEnrollment(ctx, token, anchors, different); err == nil || lost.attempts != before {
		t.Fatalf("foreign generation modified an enrolled namespace: %v", err)
	}
	bad := input
	bad.Certificates.RoleRead = bad.Certificates.Provisioner
	if _, err := withLoss.provisionDatabaseCertificateEnrollment(ctx, token, anchors, bad); err == nil || lost.attempts != before {
		t.Fatal("duplicated client certificate was accepted")
	}

	transport := bao.http.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{decodeKindPKIPEM(provisionerCertificate, "CERTIFICATE")}, PrivateKey: provisionerKey}}
	login := baoClient{origin: bao.origin, http: &http.Client{Transport: transport, Timeout: time.Second}}
	defer login.http.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"name": names.Provisioner})
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Auth struct {
			Token    string   `json:"client_token"`
			Accessor string   `json:"accessor"`
			Entity   string   `json:"entity_id"`
			Policy   []string `json:"policies"`
		} `json:"auth"`
	}
	if err := login.call(ctx, http.MethodPost, names.Namespace+"/auth/"+databaseCertMount+"/login", "", body, &response); err != nil ||
		response.Auth.Token == "" || response.Auth.Accessor == "" || response.Auth.Entity != first.Identities[0].EntityID ||
		!reflect.DeepEqual(response.Auth.Policy, []string{names.Provisioner}) {
		t.Fatalf("live certificate login did not use the published entity and policy: %v", err)
	}
	if err := login.call(ctx, http.MethodPost, "auth/"+databaseCertMount+"/login", "", body, nil); err == nil {
		t.Fatal("the Environment certificate authenticated against the root namespace")
	}
	encoded, err := json.Marshal(first)
	if err != nil || bytes.Contains(encoded, []byte(token)) || bytes.Contains(encoded, []byte(response.Auth.Token)) ||
		bytes.Contains(encoded, []byte(response.Auth.Accessor)) || bytes.Contains(encoded, []byte("-----BEGIN")) {
		t.Fatal("public receipt carried credentials or certificate material")
	}
}

type databaseEnrollmentLostReplies struct {
	next                   http.RoundTripper
	namespace, create      string
	drop                   bool
	attempts, writes, lost int
}

func (r *databaseEnrollmentLostReplies) RoundTrip(req *http.Request) (*http.Response, error) {
	setup := req.Method == http.MethodPost && (req.URL.Path == r.create || strings.HasPrefix(req.URL.Path, r.namespace)) &&
		!strings.HasSuffix(req.URL.Path, "/identity/lookup/entity")
	if setup {
		r.attempts++
	}
	response, err := r.next.RoundTrip(req)
	if setup && err == nil && response.StatusCode >= 200 && response.StatusCode < 300 {
		r.writes++
		if r.drop {
			r.lost++
			response.Body.Close()
			return nil, errors.New("test lost the reply after the OpenBao metadata write")
		}
	}
	return response, err
}

func startDatabaseEnrollmentBao(t *testing.T) (baoClient, string) {
	t.Helper()
	bao, token, _ := startDatabaseEnrollmentBaoWithCA(t)
	return bao, token
}

func startDatabaseEnrollmentBaoWithCA(t *testing.T, options ...string) (baoClient, string, []byte) {
	t.Helper()
	return startNativeTLSBao(t, "", options...)
}

func startNativeTLSBao(t *testing.T, httpsProxy string, options ...string) (baoClient, string, []byte) {
	t.Helper()
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to a local OpenBao 2.7.3 binary")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	directory := t.TempDir()
	token := uuid.NewString()
	args := []string{"server", "-dev", "-dev-tls", "-dev-no-store-token", "-dev-tls-cert-dir=" + directory, "-dev-listen-address=" + address}
	command := exec.CommandContext(t.Context(), binary, append(args, options...)...)
	command.Env = []string{"HOME=" + directory, "BAO_DEV_ROOT_TOKEN_ID=" + token, "GOMAXPROCS=2", "HTTPS_PROXY=" + httpsProxy}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until) && t.Context().Err() == nil; time.Sleep(50 * time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(directory, "vault-ca.pem"))
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(raw) {
			continue
		}
		b := baoClient{origin: "https://" + address, http: newAPIClient(roots, "127.0.0.1")}
		var state struct {
			Version     string `json:"version"`
			Initialized bool   `json:"initialized"`
			Sealed      bool   `json:"sealed"`
		}
		if err := b.call(t.Context(), http.MethodGet, "sys/health", "", nil, &state); err == nil && state.Version == "2.7.3" && state.Initialized && !state.Sealed {
			t.Cleanup(b.http.CloseIdleConnections)
			return b, token, raw
		}
		b.http.CloseIdleConnections()
	}
	t.Fatal("isolated TLS OpenBao 2.7.3 did not start")
	return baoClient{}, "", nil
}

func nativeDatabaseEnrollmentCA(t *testing.T, b baoClient, token string) (map[string]string, string) {
	t.Helper()
	ctx := t.Context()
	if err := b.mountKindPKI(ctx, token, kindPKIRootMount, kindPKIRootTTL); err != nil {
		t.Fatal(err)
	}
	var rootResponse kindPKIResponse[kindPKIIssuerData]
	if err := b.writeKindPKI(ctx, token, kindPKIRootMount+"/root/generate/internal", map[string]any{
		"common_name": kindPKIRootName, "issuer_name": "kind-root", "key_type": "ec", "key_bits": 256,
		"format": "pem", "ttl": kindPKIRootTTL.String(), "max_path_length": 1, "exclude_cn_from_sans": true,
	}, &rootResponse); err != nil {
		t.Fatal(err)
	}
	root, err := kindRoot(rootResponse.Data.Certificate, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mount := "pki-" + kindD5BindingClientCA
	if err := b.mountKindPKI(ctx, token, mount, kindPKICATTL); err != nil {
		t.Fatal(err)
	}
	keys := map[[sha256.Size]byte]bool{sha256.Sum256(root.RawSubjectPublicKeyInfo): true}
	issuer, err := b.prepareKindIntermediate(ctx, token, mount, rootResponse.Data.IssuerID, root, rootResponse.Data.Certificate, keys)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"root.crt": rootResponse.Data.Certificate, kindD5BindingClientCA + ".ca.crt": issuer.Certificate}, issuer.IssuerID
}

func nativeDatabaseEnrollmentCertificate(t *testing.T, b baoClient, token, issuerID, name string) (string, any) {
	t.Helper()
	ctx := t.Context()
	mount := "pki-" + kindD5BindingClientCA
	if err := b.writeKindPKI(ctx, token, mount+"/roles/"+name, map[string]any{
		"issuer_ref": issuerID, "ttl": "1h", "max_ttl": "1h", "key_type": "ec", "key_bits": 256,
		"allowed_domains": []string{name}, "allow_bare_domains": true, "client_flag": true, "server_flag": false,
		"key_usage": []string{"DigitalSignature"}, "generate_lease": false,
	}, nil); err != nil {
		t.Fatal(err)
	}
	key := kindPKITestKey(t)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		t.Fatal(err)
	}
	var issued kindPKIResponse[kindPKIIssuerData]
	if err := b.writeKindPKI(ctx, token, mount+"/sign/"+name, map[string]any{
		"csr":         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		"common_name": name, "exclude_cn_from_sans": true,
	}, &issued); err != nil {
		t.Fatal(err)
	}
	return issued.Data.Certificate, key
}
