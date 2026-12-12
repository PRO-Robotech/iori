// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	testKanameCaller = "spiffe://infra.example/kaname-history-reader"
	testKanameKey    = "/iori/" + testInstallation + "/kaname-registration-history"
	testKanameCN     = "iori-kaname-history-etcd-reader"
)

type kanameHistoryVector struct {
	PublicKey string          `json:"publicKey"`
	Challenge json.RawMessage `json:"challenge"`
	Proof     json.RawMessage `json:"proof"`
}

func TestKanameHistorySigningMatchesKanameGolden(t *testing.T) {
	vector, challenge, proof := testKanameVector(t)
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	private := ed25519.NewKeyFromSeed(seed[:])
	if public := base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)); public != vector.PublicKey {
		t.Fatalf("unexpected public key %s", public)
	}
	got, err := signKanameHistory(private, challenge, proof.Fence, proof.ObservedAt)
	if err != nil || !bytes.Equal(got, vector.Proof) {
		t.Fatalf("proof differs from Kaname wire vector: %s, %v", got, err)
	}
}

func TestKanameHistoryOwnerReadsLiveExactKey(t *testing.T) {
	_, challenge, goldenProof := testKanameVector(t)
	challenge.InstallationID = testInstallation
	active := kanameHistoryRecord{Version: 1, Kind: kanameHistoryKind, InstallationID: testInstallation,
		Active: true, Generation: goldenProof.Fence.Generation, Primary: &goldenProof.Fence.Primary,
		CheckpointDigest: goldenProof.Fence.CheckpointDigest, MinimumFlushLSN: goldenProof.Fence.MinimumFlushLSN}
	closed := kanameHistoryRecord{Version: active.Version, Kind: active.Kind, InstallationID: active.InstallationID, Generation: active.Generation}
	advanced := active
	advanced.MinimumFlushLSN = "1/90"
	next := active
	next.Generation = "8"
	newPrimary := challenge.Primary
	newPrimary.Timeline = "00000003"
	newPrimary.StartedAt = newPrimary.StartedAt.Add(time.Hour)
	next.Primary = &newPrimary

	var current atomic.Pointer[etcdserverpb.RangeResponse]
	var reads atomic.Int32
	etcdCA := newAuthorityTestCA(t)
	endpoint := startTestEtcd(t, testEtcdMemberID, etcdCA, etcdCA.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1"),
		func(ctx context.Context, req *etcdserverpb.RangeRequest) (*etcdserverpb.RangeResponse, error) {
			reads.Add(1)
			if !proto.Equal(req, &etcdserverpb.RangeRequest{Key: []byte(testKanameKey), Limit: 1}) {
				t.Errorf("expected the exact linearizable key range, got %v", req)
			}
			remote, ok := peer.FromContext(ctx)
			if !ok || remote.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0].Subject.CommonName != testKanameCN {
				t.Error("expected the dedicated exact-key mTLS identity")
			}
			if reply := current.Load(); reply != nil {
				return reply, nil
			}
			return nil, status.Error(codes.Unavailable, "quorum unavailable")
		})
	config := testEtcdConfig(t, etcdCA, endpoint)
	config.Key = testKanameKey
	config.ClientCertificate = testEtcdCertificate(t, etcdCA, testKanameCN, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	reader, err := NewEtcdKanameHistoryReader(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewKanameHistoryOwner(KanameHistoryOwnerConfig{InstallationID: testInstallation,
		CallerURI: testKanameCaller, Timeout: time.Second, SigningKey: private}, reader)
	if err != nil {
		t.Fatal(err)
	}
	httpCA := newAuthorityTestCA(t)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: httpCA.roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	pinned := httpCA.issue(t, x509.ExtKeyUsageClientAuth, "", testKanameCaller)
	client := testKanameHTTPClient(t, roots, pinned)

	withRecord := func(record kanameHistoryRecord, revision, version int64) *etcdserverpb.RangeResponse {
		t.Helper()
		reply := testEtcdReply(testEtcdMemberID, marshalKanameTest(t, record))
		reply.Kvs[0].Key = []byte(testKanameKey)
		reply.Kvs[0].ModRevision, reply.Kvs[0].Version = revision, version
		return reply
	}
	current.Store(withRecord(active, 89, 2))
	body := marshalKanameTest(t, challenge)
	foreign := challenge
	foreign.InstallationID = "wrong-installation"
	for _, tc := range []struct {
		name, method, path, contentType, encoding string
		client                                    *http.Client
		body                                      []byte
		status                                    int
	}{
		{name: "existing WAL route isolated", path: verifyPath, body: body, status: http.StatusNotFound},
		{name: "aliased route", path: "/v1/kaname/iori-history/%63onfirm", body: body, status: http.StatusNotFound},
		{name: "empty query", path: kanameHistoryPath + "?", body: body, status: http.StatusNotFound},
		{name: "different method", method: http.MethodGet, body: body, status: http.StatusMethodNotAllowed},
		{name: "different installation", body: marshalKanameTest(t, foreign), status: http.StatusForbidden},
		{name: "other URI trusted by TLS CA", body: body, status: http.StatusForbidden,
			client: testKanameHTTPClient(t, roots, httpCA.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://infra.example/other"))},
		{name: "ambiguous TLS URI", body: body, status: http.StatusForbidden,
			client: testKanameHTTPClient(t, roots, httpCA.issue(t, x509.ExtKeyUsageClientAuth, "", testKanameCaller, "spiffe://infra.example/other"))},
		{name: "duplicate field", body: append([]byte(`{"installationId":"`+testInstallation+`",`), body[1:]...), status: http.StatusBadRequest},
		{name: "noncanonical time", body: bytes.Replace(body, []byte(".123456Z"), []byte(".1234560Z"), 1), status: http.StatusBadRequest},
		{name: "noncanonical nonce", body: bytes.Replace(body, []byte(challenge.Nonce), []byte(challenge.Nonce+"="), 1), status: http.StatusBadRequest},
		{name: "unknown nested field", body: bytes.Replace(body, []byte(`"databaseOid":`), []byte(`"extra":0,"databaseOid":`), 1), status: http.StatusBadRequest},
		{name: "trailing whitespace", body: append(bytes.Clone(body), ' '), status: http.StatusBadRequest},
		{name: "oversized challenge", body: bytes.Repeat([]byte{'x'}, maxKanameHistoryBody+1), status: http.StatusRequestEntityTooLarge},
		{name: "different media type", contentType: "text/plain", body: body, status: http.StatusUnsupportedMediaType},
		{name: "content encoding", encoding: "gzip", body: body, status: http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method, path, media, caller := http.MethodPost, kanameHistoryPath, "application/json", client
			if tc.method != "" {
				method = tc.method
			}
			if tc.path != "" {
				path = tc.path
			}
			if tc.contentType != "" {
				media = tc.contentType
			}
			if tc.client != nil {
				caller = tc.client
			}
			req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", media)
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			testKanameHTTPReply(t, caller, req, tc.status)
		})
	}
	if reads.Load() != 0 {
		t.Fatalf("invalid callers or requests reached etcd %d times", reads.Load())
	}

	confirm := func(t *testing.T, query kanameHistoryChallenge, wantCode int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+kanameHistoryPath,
			bytes.NewReader(marshalKanameTest(t, query)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		return testKanameHTTPReply(t, client, req, wantCode)
	}
	secondNonce := challenge
	secondNonce.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, kanameHistoryNonceSize))
	for _, query := range []kanameHistoryChallenge{challenge, secondNonce} {
		response := confirm(t, query, http.StatusOK)
		if !testKanameProofSignature(t, public, query, response, "89", active.MinimumFlushLSN) {
			t.Fatal("proof did not sign the exact challenge")
		}
		other := challenge
		if other.Nonce == query.Nonce {
			other = secondNonce
		}
		if testKanameProofSignature(t, public, other, response, "89", active.MinimumFlushLSN) {
			t.Fatal("another challenge reused a proof")
		}
	}
	for _, change := range []func(*kanameHistoryPrimary){
		func(p *kanameHistoryPrimary) { p.DatabaseOID++ },
		func(p *kanameHistoryPrimary) { p.SystemIdentifier = "1" },
		func(p *kanameHistoryPrimary) { p.BootstrapTimeline = "00000002" },
		func(p *kanameHistoryPrimary) { p.BootstrappedAt = p.BootstrappedAt.Add(time.Microsecond) },
		func(p *kanameHistoryPrimary) { p.Timeline = "00000003" },
		func(p *kanameHistoryPrimary) { p.StartedAt = p.StartedAt.Add(time.Microsecond) },
	} {
		mismatch := challenge
		change(&mismatch.Primary)
		confirm(t, mismatch, http.StatusServiceUnavailable)
	}
	if count := reads.Load(); count != 8 {
		t.Fatalf("each valid challenge must read the live key: got %d reads, want 8", count)
	}
	current.Store(withRecord(advanced, 90, 3))
	if response := confirm(t, challenge, http.StatusOK); !testKanameProofSignature(t, public, challenge, response, "90", advanced.MinimumFlushLSN) {
		t.Fatal("advancing WAL floor must be bound to the key modification revision")
	}
	for _, tc := range []struct {
		name  string
		reply *etcdserverpb.RangeResponse
	}{
		{"stale revision", withRecord(active, 89, 2)},
		{"closed generation", withRecord(closed, 91, 4)},
		{"reopened generation", withRecord(advanced, 92, 5)},
		{"empty key", &etcdserverpb.RangeResponse{Header: withRecord(next, 93, 6).Header}},
		{"unavailable quorum", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current.Store(tc.reply)
			confirm(t, challenge, http.StatusServiceUnavailable)
		})
	}
	wrongType := withRecord(next, 93, 6)
	wrongType.Kvs[0].Value = testEtcdRecord(t, testAdmission())
	current.Store(wrongType)
	confirm(t, challenge, http.StatusServiceUnavailable)
	wrongCluster := withRecord(next, 94, 7)
	wrongCluster.Header.ClusterId++
	current.Store(wrongCluster)
	confirm(t, challenge, http.StatusServiceUnavailable)
	current.Store(withRecord(next, 95, 8))
	confirm(t, challenge, http.StatusServiceUnavailable)
	promoted := challenge
	promoted.Primary = newPrimary
	if response := confirm(t, promoted, http.StatusOK); !testKanameProofSignature(t, public, promoted, response, "95", next.MinimumFlushLSN) {
		t.Fatal("expected new generation to admit its exact primary")
	}
}

func TestKanameHistoryRejectsMalformedEnrollment(t *testing.T) {
	_, challenge, proof := testKanameVector(t)
	active := kanameHistoryRecord{Version: 1, Kind: kanameHistoryKind, InstallationID: challenge.InstallationID,
		Active: true, Generation: proof.Fence.Generation, Primary: &challenge.Primary,
		CheckpointDigest: proof.Fence.CheckpointDigest, MinimumFlushLSN: proof.Fence.MinimumFlushLSN}
	raw := string(marshalKanameTest(t, active))
	for _, tt := range []struct{ name, record string }{
		{"wrong kind", strings.Replace(raw, kanameHistoryKind, "iori-wal-admission", 1)},
		{"untrusted revision", `{"revision":"89",` + raw[1:]},
		{"duplicate generation", `{"generation":"7",` + raw[1:]},
		{"missing OID", strings.Replace(raw, `"databaseOid":16385,`, "", 1)},
		{"missing historical timeline", strings.Replace(raw, `"bootstrapTimeline":"00000001",`, "", 1)},
		{"zero timeline", strings.Replace(raw, "00000002", "00000000", 1)},
		{"non-UTC start", strings.Replace(raw, ".654321Z", ".654321+00:00", 1)},
		{"noncanonical active generation", strings.Replace(raw, `"generation":"7"`, `"generation":"07"`, 1)},
		{"zero active generation", strings.Replace(raw, `"generation":"7"`, `"generation":"0"`, 1)},
		{"wrong installation", strings.Replace(raw, `"installationId":"`+active.InstallationID+`"`, `"installationId":"other"`, 1)},
		{"malformed digest", strings.Replace(raw, "sha256:", "sha512:", 1)},
		{"zero WAL floor", strings.Replace(raw, `"1/80"`, `"0/0"`, 1)},
		{"lowercase WAL floor", strings.Replace(raw, `"1/80"`, `"1/a0"`, 1)},
		{"closed record carries grant", strings.Replace(raw, `"active":true`, `"active":false`, 1)},
		{"oversized record", raw + strings.Repeat(" ", maxEtcdRecordBytes)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if fence, valid := decodeKanameHistoryRecord([]byte(tt.record), active.InstallationID); valid {
				t.Fatalf("malformed enrollment was accepted: %+v", fence)
			}
		})
	}
}

func testKanameVector(t *testing.T) (kanameHistoryVector, kanameHistoryChallenge, kanameHistoryProof) {
	t.Helper()
	data, err := os.ReadFile("testdata/kaname_history_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector kanameHistoryVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	challenge, valid := decodeKanameHistoryChallenge(vector.Challenge)
	var proof kanameHistoryProof
	if err := json.Unmarshal(vector.Proof, &proof); err != nil || !valid {
		t.Fatalf("invalid golden fixture: %v", err)
	}
	return vector, challenge, proof
}

func testKanameHTTPClient(t *testing.T, roots *x509.CertPool, certificate tls.Certificate) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func testKanameHTTPReply(t *testing.T, client *http.Client, req *http.Request, wantStatus int) []byte {
	t.Helper()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != wantStatus || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, want %d; body %s; error %v", res.StatusCode, wantStatus, body, err)
	}
	if wantStatus == http.StatusOK && res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected proof content type: %q", res.Header.Get("Content-Type"))
	}
	if wantStatus != http.StatusOK && bytes.Contains(body, []byte(`"signature"`)) {
		t.Fatalf("denied confirmation contained a proof: %s", body)
	}
	return body
}

func testKanameProofSignature(t *testing.T, key ed25519.PublicKey, query kanameHistoryChallenge, response []byte, revision, floor string) bool {
	t.Helper()
	var reply struct {
		Fence      json.RawMessage `json:"fence"`
		ObservedAt string          `json:"observedAt"`
		Signature  string          `json:"signature"`
	}
	var fence kanameHistoryFence
	if json.Unmarshal(response, &reply) != nil || json.Unmarshal(reply.Fence, &fence) != nil ||
		!fence.Active || fence.Primary != query.Primary || fence.Revision != revision || fence.MinimumFlushLSN != floor {
		return false
	}
	stamp, err := time.Parse(time.RFC3339Nano, reply.ObservedAt)
	if err != nil || stamp.Location() != time.UTC || time.Since(stamp) > 5*time.Second {
		return false
	}
	challenge := marshalKanameTest(t, query)
	message := []byte(`kaname.iori-history.confirm.v1` + "\x00" + `{"challenge":` + string(challenge) +
		`,"fence":` + string(reply.Fence) + `,"observedAt":"` + reply.ObservedAt + `"}`)
	signature, err := base64.RawURLEncoding.Strict().DecodeString(reply.Signature)
	return err == nil && ed25519.Verify(key, message, signature)
}

func marshalKanameTest(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
