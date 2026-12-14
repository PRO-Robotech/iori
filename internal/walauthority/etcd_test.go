// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	testEtcdClusterID = uint64(0xb123456789abcdef)
	testEtcdMemberID  = uint64(0xa123456789abcdef)
	testAdmissionKey  = "/iori/" + testInstallation + "/wal-admission"
	testEtcdReaderCN  = "iori-wal-reader"
)

type testEtcdRange func(context.Context, *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error)

type testEtcdServer struct {
	etcdserverpb.UnimplementedKVServer
	rangeRead testEtcdRange
}

func (s testEtcdServer) Range(ctx context.Context, req *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
	return s.rangeRead(ctx, req)
}

func testEtcdConfig(t *testing.T, ca authorityTestCA, endpoints ...EtcdEndpoint) EtcdConfig {
	t.Helper()
	return EtcdConfig{
		InstallationID: testInstallation, Key: testAdmissionKey, ClusterID: strconv.FormatUint(testEtcdClusterID, 16),
		Endpoints: endpoints, RootCAs: ca.roots, ClientCertificate: testEtcdClientCertificate(t, ca),
	}
}

func testEtcdClientCertificate(t *testing.T, ca authorityTestCA) tls.Certificate {
	t.Helper()
	return testEtcdCertificate(t, ca, testEtcdReaderCN, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
}

func testEtcdCertificate(t *testing.T, ca authorityTestCA, name string, usage x509.ExtKeyUsage, expiry time.Time) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: private}
}

func TestEtcdAdmissionReaderChecksExpiryOnWarmConnection(t *testing.T) {
	for _, withBackup := range []bool{false, true} {
		name := "single member"
		if withBackup {
			name = "with valid fallback"
		}
		t.Run(name, func(t *testing.T) {
			ca := newAuthorityTestCA(t)
			want := testAdmission()
			record := testEtcdRecord(t, want)
			clock := time.Now().Truncate(time.Second)
			firstExpiry := clock.Add(5 * time.Minute)
			firstCert := testEtcdCertificate(t, ca, "etcd-first", x509.ExtKeyUsageServerAuth, firstExpiry)
			firstConnections := make(chan string, 3)
			first := startTestEtcd(t, testEtcdMemberID, ca, firstCert,
				func(ctx context.Context, _ *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
					p, _ := peer.FromContext(ctx)
					firstConnections <- p.Addr.String()
					return testEtcdReply(testEtcdMemberID, record), nil
				},
			)
			endpoints := []EtcdEndpoint{first}
			var backupCalls atomic.Int32
			if withBackup {
				backupCert := testEtcdCertificate(t, ca, "etcd-backup", x509.ExtKeyUsageServerAuth, clock.Add(time.Hour))
				endpoints = append(endpoints, startTestEtcd(t, testEtcdMemberID+1, ca, backupCert,
					func(context.Context, *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
						backupCalls.Add(1)
						return testEtcdReply(testEtcdMemberID+1, record), nil
					},
				))
			}
			config := testEtcdConfig(t, ca, endpoints...)
			clientExpiry := clock.Add(30 * time.Minute)
			config.ClientCertificate = testEtcdCertificate(t, ca, testEtcdReaderCN, x509.ExtKeyUsageClientAuth, clientExpiry)
			reader := mustTestEtcdReader(t, config)
			reader.now = func() time.Time { return clock }
			if got, err := reader.CurrentAdmission(t.Context(), testInstallation); err != nil || got != want {
				t.Fatalf("warm read = %+v, %v; want %+v", got, err, want)
			}
			clock = firstExpiry.Add(time.Second)
			got, err := reader.CurrentAdmission(t.Context(), testInstallation)
			if withBackup {
				if err != nil || got != want || backupCalls.Load() != 1 {
					t.Fatalf("expired peer should use live fallback, got %+v, %v (%d fallback calls)", got, err, backupCalls.Load())
				}
			} else if !errors.Is(err, errUnavailable) || got != (Admission{}) {
				t.Fatalf("expired peer should deny approval, got %+v, %v", got, err)
			}
			if len(firstConnections) != 2 {
				t.Fatalf("expected two requests on the initial member, got %d", len(firstConnections))
			}
			if before, after := <-firstConnections, <-firstConnections; before != after {
				t.Fatal("expiry check did not exercise reuse of the same TLS connection")
			}
			clock = clientExpiry.Add(time.Second)
			if got, err := reader.CurrentAdmission(t.Context(), testInstallation); !errors.Is(err, errUnavailable) || got != (Admission{}) {
				t.Fatalf("expired client credential should deny approval, got %+v, %v", got, err)
			}
			if len(firstConnections) != 0 || (withBackup && backupCalls.Load() != 1) {
				t.Fatal("expired client credential reached an etcd member")
			}
		})
	}
}

func TestTLSPeerRequiresCurrentChainForPresentedLeaf(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("leaf"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	other := &x509.Certificate{Raw: []byte("other leaf"), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	valid := &x509.Certificate{NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	expired := &x509.Certificate{NotBefore: leaf.NotBefore, NotAfter: now.Add(-time.Minute)}
	state := tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf, expired}, {other, valid}, {leaf, nil}}}
	if ownerhttp.PeerValidAt(state, now) {
		t.Fatal("only chains for another leaf or with invalid certificates were accepted")
	}
	state.VerifiedChains = append(state.VerifiedChains, []*x509.Certificate{leaf, valid})
	if !ownerhttp.PeerValidAt(state, now) {
		t.Fatal("current verified chain for the actual leaf was rejected")
	}
}

func startTestEtcd(t *testing.T, memberID uint64, ca authorityTestCA, certificate tls.Certificate, read testEtcdRange, auth ...tls.ClientAuthType) EtcdEndpoint {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clientAuth := tls.RequireAndVerifyClientCert
	if len(auth) == 1 {
		clientAuth = auth[0]
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{certificate}, ClientCAs: ca.roots, ClientAuth: clientAuth,
		MinVersion: tls.VersionTLS12,
	})))
	etcdserverpb.RegisterKVServer(server, testEtcdServer{rangeRead: read})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return EtcdEndpoint{
		Address: listener.Addr().String(), MemberID: strconv.FormatUint(memberID, 16),
		CertificateSHA256: sha256.Sum256(certificate.Certificate[0]),
	}
}

func mustTestEtcdReader(t *testing.T, config EtcdConfig) *EtcdAdmissionReader {
	t.Helper()
	reader, err := NewEtcdAdmissionReader(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader
}

func testEtcdRecord(t *testing.T, admission Admission) []byte {
	t.Helper()
	record := etcdAdmissionRecord{
		Version: wireVersion, InstallationID: admission.InstallationID,
		Generation: strconv.FormatUint(admission.Generation, 10), Active: admission.Active,
	}
	if admission.Active {
		primary, standby := wirePrimary(admission.Primary), etcdStandby(admission.Standby)
		record.Primary, record.PrimaryPeerIdentity, record.Standby = &primary, admission.PrimaryPeerIdentity, &standby
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func testEtcdReply(memberID uint64, record []byte) *etcdserverpb.RangeResponse {
	return &etcdserverpb.RangeResponse{
		Header: &etcdserverpb.ResponseHeader{ClusterId: testEtcdClusterID, MemberId: memberID, RaftTerm: 1, Revision: 101},
		Kvs:    []*mvccpb.KeyValue{{Key: []byte(testAdmissionKey), CreateRevision: 80, ModRevision: 89, Version: 2, Value: record}},
		Count:  1,
	}
}

func TestEtcdAdmissionReaderUsesCurrentExactKey(t *testing.T) {
	ca := newAuthorityTestCA(t)
	certificate := ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1")
	active := testAdmission()
	closed := Admission{InstallationID: active.InstallationID, Generation: active.Generation, Revision: active.Revision + 1}
	activeRecord, closedRecord := testEtcdRecord(t, active), testEtcdRecord(t, closed)
	var calls atomic.Int32
	endpoint := startTestEtcd(t, testEtcdMemberID, ca, certificate,
		func(ctx context.Context, req *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
			if !proto.Equal(req, &etcdserverpb.RangeRequest{Key: []byte(testAdmissionKey), Limit: 1}) {
				t.Errorf("unexpected range request: %+v", req)
			}
			p, ok := peer.FromContext(ctx)
			if !ok {
				t.Error("missing peer identity")
			} else if info, ok := p.AuthInfo.(credentials.TLSInfo); !ok || len(info.State.VerifiedChains) == 0 ||
				info.State.PeerCertificates[0].Subject.CommonName != testEtcdReaderCN {
				t.Error("missing verified reader certificate")
			}
			if values := metadata.ValueFromIncomingContext(ctx, "token"); len(values) != 0 {
				t.Error("reader forwarded caller authorization metadata")
			}
			reply := testEtcdReply(testEtcdMemberID, activeRecord)
			switch calls.Add(1) {
			case 1:
			case 2:
				reply.Header.Revision++
			case 3:
				reply.Kvs[0].ModRevision, reply.Kvs[0].Version, reply.Kvs[0].Value = int64(closed.Revision), 3, closedRecord
			default:
				t.Error("unexpected RPC")
			}
			return reply, nil
		},
	)
	reader := mustTestEtcdReader(t, testEtcdConfig(t, ca, endpoint))
	ctx := metadata.AppendToOutgoingContext(t.Context(), "token", "unrelated-caller-credential")
	if _, err := reader.CurrentAdmission(ctx, "different-installation"); err == nil {
		t.Fatal("foreign scope was accepted")
	}
	for _, want := range []Admission{active, active, closed} {
		got, err := reader.CurrentAdmission(ctx, testInstallation)
		if err != nil || got != want {
			t.Fatalf("CurrentAdmission = %+v, %v; want %+v", got, err, want)
		}
	}
	if count := calls.Load(); count != 3 {
		t.Fatalf("issued %d RPCs; want 3", count)
	}
}

func TestEtcdAdmissionReaderPinsEachTLSMember(t *testing.T) {
	ca, foreignCA := newAuthorityTestCA(t), newAuthorityTestCA(t)
	record := testEtcdRecord(t, testAdmission())
	for _, tt := range []struct {
		name   string
		issuer authorityTestCA
		san    string
		auth   tls.ClientAuthType
		change func(*EtcdEndpoint)
		want   bool
	}{
		{"exact member", ca, "127.0.0.1", tls.RequireAndVerifyClientCert, nil, true},
		{"pinned member never requests client certificate", ca, "127.0.0.1", tls.NoClientCert, nil, false},
		{"foreign CA with exact pin", foreignCA, "127.0.0.1", tls.RequireAndVerifyClientCert, nil, false},
		{"wrong SAN with exact pin", ca, "127.0.0.2", tls.RequireAndVerifyClientCert, nil, false},
		{"trusted CA and SAN with wrong pin", ca, "127.0.0.1", tls.RequireAndVerifyClientCert,
			func(endpoint *EtcdEndpoint) { endpoint.CertificateSHA256[0] ^= 1 }, false},
		{"TLS member and header member differ", ca, "127.0.0.1", tls.RequireAndVerifyClientCert,
			func(endpoint *EtcdEndpoint) { endpoint.MemberID = "1" }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			certificate := tt.issuer.issue(t, x509.ExtKeyUsageServerAuth, tt.san)
			endpoint := startTestEtcd(t, testEtcdMemberID, ca, certificate, func(context.Context, *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
				return testEtcdReply(testEtcdMemberID, record), nil
			}, tt.auth)
			if tt.change != nil {
				tt.change(&endpoint)
			}
			reader := mustTestEtcdReader(t, testEtcdConfig(t, ca, endpoint))
			if got, err := reader.CurrentAdmission(t.Context(), testInstallation); (err == nil) != tt.want {
				t.Fatalf("CurrentAdmission = %+v, %v", got, err)
			}
		})
	}
}

func TestEtcdAdmissionReaderFailsOverTransportOnly(t *testing.T) {
	ca := newAuthorityTestCA(t)
	active := testAdmission()
	record := testEtcdRecord(t, active)
	for _, mode := range []string{"unavailable", "unauthorized", "wrong cluster"} {
		t.Run(mode, func(t *testing.T) {
			var first, second atomic.Int32
			primary := startTestEtcd(t, testEtcdMemberID, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1"),
				func(context.Context, *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
					first.Add(1)
					switch mode {
					case "unavailable":
						return nil, status.Error(codes.Unavailable, "quorum endpoint unavailable")
					case "unauthorized":
						return nil, status.Error(codes.PermissionDenied, "key access denied")
					default:
						reply := testEtcdReply(testEtcdMemberID, record)
						reply.Header.ClusterId++
						return reply, nil
					}
				},
			)
			backup := startTestEtcd(t, testEtcdMemberID+1, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1"),
				func(context.Context, *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
					second.Add(1)
					return testEtcdReply(testEtcdMemberID+1, record), nil
				},
			)
			reader := mustTestEtcdReader(t, testEtcdConfig(t, ca, primary, backup))
			got, err := reader.CurrentAdmission(t.Context(), testInstallation)
			if mode == "unavailable" {
				if err != nil || got != active {
					t.Fatalf("failover read = %+v, %v", got, err)
				}
				if _, err := reader.CurrentAdmission(t.Context(), testInstallation); err != nil || second.Load() != 2 {
					t.Fatalf("subsequent read should prefer live member: %v, %d backup calls", err, second.Load())
				}
			} else if err == nil || second.Load() != 0 {
				t.Fatalf("invalid response triggered fallback: response %+v, error %v, %d backup calls", got, err, second.Load())
			}
			if count := first.Load(); count != 1 {
				t.Fatalf("initial member received %d reads; want 1", count)
			}
		})
	}
}

func TestEtcdAdmissionReaderRejectsInvalidResponse(t *testing.T) {
	record := testEtcdRecord(t, testAdmission())
	reader := etcdExactReader{installationID: testInstallation, clusterID: testEtcdClusterID, key: testAdmissionKey}
	for _, tt := range []struct {
		name   string
		change func(*etcdserverpb.RangeResponse)
	}{
		{"missing header", func(r *etcdserverpb.RangeResponse) { r.Header = nil }},
		{"zero raft term", func(r *etcdserverpb.RangeResponse) { r.Header.RaftTerm = 0 }},
		{"missing count", func(r *etcdserverpb.RangeResponse) { r.Count = 0 }},
		{"missing record", func(r *etcdserverpb.RangeResponse) { r.Kvs = nil }},
		{"null record", func(r *etcdserverpb.RangeResponse) { r.Kvs[0] = nil }},
		{"duplicate record", func(r *etcdserverpb.RangeResponse) { r.Kvs = append(r.Kvs, r.Kvs[0]) }},
		{"partial range", func(r *etcdserverpb.RangeResponse) { r.More = true }},
		{"different exact key", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].Key = []byte(testAdmissionKey + "-sibling") }},
		{"lease", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].Lease = 1 }},
		{"missing KV version", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].Version = 0 }},
		{"missing create revision", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].CreateRevision = 0 }},
		{"mod revision before create", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].ModRevision = 79 }},
		{"mod revision after header", func(r *etcdserverpb.RangeResponse) { r.Kvs[0].ModRevision = 102 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := testEtcdReply(testEtcdMemberID, record)
			tt.change(reply)
			if _, _, ok := reader.decodeResponse(testEtcdMemberID, reply); ok {
				t.Fatal("invalid etcd response was accepted")
			}
		})
	}
}

func TestEtcdAdmissionRecordStrictFields(t *testing.T) {
	active := testAdmission()
	raw := string(testEtcdRecord(t, active))
	closed := string(testEtcdRecord(t, Admission{InstallationID: testInstallation, Generation: 23}))
	for _, tt := range []struct {
		name   string
		record string
	}{
		{"missing active", strings.Replace(raw, `"active":true,`, "", 1)},
		{"null primary", strings.Replace(raw, `"primary":{`, `"primary":null,"extra":{`, 1)},
		{"null standby", strings.Replace(raw, `"standby":{`, `"standby":null,"extra":{`, 1)},
		{"uppercase field", strings.Replace(raw, `"installationId"`, `"InstallationId"`, 1)},
		{"unknown field", `{"etag":"foo",` + raw[1:]},
		{"duplicate field", `{"active":true,` + raw[1:]},
		{"duplicate nested field", strings.Replace(raw, `"remote":true`, `"remote":true,"remote":true`, 1)},
		{"missing nested field", strings.Replace(raw, `,"remote":true`, "", 1)},
		{"remote false", strings.Replace(raw, `"remote":true`, `"remote":false`, 1)},
		{"shared credential", strings.Replace(raw, string(active.Standby.PeerIdentity), string(active.PrimaryPeerIdentity), 1)},
		{"noncanonical generation", strings.Replace(raw, `"23"`, `"023"`, 1)},
		{"zero active generation", strings.Replace(raw, `"23"`, `"0"`, 1)},
		{"numeric generation", strings.Replace(raw, `"23"`, `23`, 1)},
		{"closed carries grant", strings.Replace(raw, `"active":true`, `"active":false`, 1)},
		{"closed missing generation", strings.Replace(closed, `"generation":"23",`, "", 1)},
		{"unexpected scope", strings.Replace(raw, testInstallation, "elsewhere", 1)},
		{"invalid UTF-8", strings.Replace(raw, testInstallation, "\xff", 1)},
		{"second value", raw + `{}`},
		{"oversized", raw + strings.Repeat(" ", maxEtcdRecordBytes)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if record, ok := DecodeAdmissionRecord([]byte(tt.record), testInstallation); ok {
				t.Fatalf("invalid record accepted: %+v", record)
			}
		})
	}
	if never, ok := DecodeAdmissionRecord([]byte(strings.Replace(closed, `"23"`, `"0"`, 1)), testInstallation); !ok || never.Active || never.Generation != 0 {
		t.Fatalf("initial closure = %+v, valid %v", never, ok)
	}
}

func TestEtcdAdmissionReaderVetoesRevisionRegression(t *testing.T) {
	r := new(etcdExactReader)
	firstDigest := sha256.Sum256([]byte("initial-record"))
	secondDigest := sha256.Sum256([]byte("next-record"))
	for _, tt := range []struct {
		name     string
		revision etcdRecordRevision
		want     bool
	}{
		{"initial", etcdRecordRevision{80, 89, 2, firstDigest}, true},
		{"same", etcdRecordRevision{80, 89, 2, firstDigest}, true},
		{"regressed mod revision", etcdRecordRevision{80, 88, 1, firstDigest}, false},
		{"equivocal record", etcdRecordRevision{80, 89, 2, secondDigest}, false},
		{"disputed record", etcdRecordRevision{80, 89, 2, firstDigest}, false},
		{"replacement key", etcdRecordRevision{95, 95, 1, secondDigest}, false},
		{"nonmonotonic KV version", etcdRecordRevision{80, 96, 2, secondDigest}, false},
		{"new revision", etcdRecordRevision{80, 101, 3, secondDigest}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.observeRevision(t.Context(), tt.revision); got != tt.want {
				t.Fatalf("observeRevision = %v; want %v", got, tt.want)
			}
		})
	}
}

func TestEtcdAdmissionReaderDeniesExpiredContext(t *testing.T) {
	ca := newAuthorityTestCA(t)
	endpoint := startTestEtcd(t, testEtcdMemberID, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1"),
		func(ctx context.Context, _ *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	)
	config := testEtcdConfig(t, ca, endpoint)
	config.Timeout = 100 * time.Millisecond
	reader := mustTestEtcdReader(t, config)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, run := range []context.Context{ctx, t.Context()} {
		if _, err := reader.CurrentAdmission(run, testInstallation); !errors.Is(err, errUnavailable) {
			t.Fatalf("expected unavailable, got %v", err)
		}
	}
}

func TestEtcdAdmissionReaderValidatesConfig(t *testing.T) {
	ca := newAuthorityTestCA(t)
	certificate := ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1")
	first := EtcdEndpoint{Address: "example.com:2379", MemberID: "12", CertificateSHA256: sha256.Sum256(certificate.Certificate[0])}
	for _, tt := range []struct {
		name   string
		change func(*EtcdConfig)
	}{
		{"no endpoint", func(c *EtcdConfig) { c.Endpoints = nil }},
		{"missing port", func(c *EtcdConfig) { c.Endpoints[0].Address = "example.com" }},
		{"scheme", func(c *EtcdConfig) { c.Endpoints[0].Address = "http://example.com:2379" }},
		{"noncanonical host", func(c *EtcdConfig) { c.Endpoints[0].Address = "EXAMPLE.com:2379" }},
		{"noncanonical port", func(c *EtcdConfig) { c.Endpoints[0].Address = "example.com:02379" }},
		{"invalid ID", func(c *EtcdConfig) { c.ClusterID = "00ab" }},
		{"zero member", func(c *EtcdConfig) { c.Endpoints[0].MemberID = "0" }},
		{"missing exact certificate pin", func(c *EtcdConfig) { c.Endpoints[0].CertificateSHA256 = [32]byte{} }},
		{"repeated endpoint", func(c *EtcdConfig) { c.Endpoints = append(c.Endpoints, first) }},
		{"repeated leaf on different member", func(c *EtcdConfig) {
			other := first
			other.Address, other.MemberID = "other.com:2379", "13"
			c.Endpoints = append(c.Endpoints, other)
		}},
		{"relative key", func(c *EtcdConfig) { c.Key = "iori/key" }},
		{"noncanonical key", func(c *EtcdConfig) { c.Key = "/iori/../key" }},
		{"nil roots", func(c *EtcdConfig) { c.RootCAs = nil }},
		{"no common name", func(c *EtcdConfig) { c.ClientCertificate = ca.issue(t, x509.ExtKeyUsageClientAuth, "") }},
		{"unbounded timeout", func(c *EtcdConfig) { c.Timeout = time.Minute }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := testEtcdConfig(t, ca, first)
			tt.change(&config)
			if reader, err := NewEtcdAdmissionReader(config); err == nil {
				_ = reader.Close()
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}
