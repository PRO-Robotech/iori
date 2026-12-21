// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBootstrapTLSDial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failure  error
		canceled bool
		want     int
	}{
		{"timeout", os.ErrDeadlineExceeded, false, 2},
		{"invalid TLS", x509.UnknownAuthorityError{}, false, 1},
		{"denied", os.ErrPermission, false, 1},
		{"canceled", os.ErrDeadlineExceeded, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			count := 0
			dial := bootstrapTLSDial(func(c context.Context, network, address string) (net.Conn, error) {
				count++
				if c != ctx || network != "tcp" || address != "openbao:8200" {
					t.Fatal("changed TLS destination or deadline")
				}
				if tc.canceled {
					cancel()
				}
				return nil, tc.failure
			})
			conn, err := dial(ctx, "tcp", "openbao:8200")
			if err != tc.failure || count != tc.want || conn != nil {
				t.Errorf("got %d connections, want %d with original error", count, tc.want)
			}
		})
	}
}

func TestBootstrapTLSConnectionRetryDoesNotReplayTheRequest(t *testing.T) {
	var calls, dials atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/v1/sys/policies/acl/fixture" {
			t.Error("unexpected request")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	client := s.Client()
	transport := client.Transport.(*http.Transport)
	dialer := tls.Dialer{Config: transport.TLSClientConfig}
	transport.DialTLSContext = bootstrapTLSDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return nil, os.ErrDeadlineExceeded
		}
		return dialer.DialContext(ctx, network, addr)
	})
	bao := baoClient{origin: s.URL, http: client}
	if err := bao.call(t.Context(), http.MethodPost, "sys/policies/acl/fixture", kindPKITestToken, []byte("{}"), nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || dials.Load() != 2 {
		t.Fatalf("received %d requests on %d attempts", calls.Load(), dials.Load())
	}
}

func TestIssuerPolicyExistsRequiresExactConflict(t *testing.T) {
	const conflict = `{"errors":["check-and-set parameter set to -1 on existing entry"]}`
	if !issuerPolicyExists(strings.NewReader(conflict)) {
		t.Fatal("expected native create-only conflict")
	}
	for _, body := range []string{
		`{"errors":["permission denied"]}`,
		`{"errors":["check-and-set parameter set to -1 on existing entry","another error"]}`,
		`{"errors":[],"errors":["check-and-set parameter set to -1 on existing entry"]}`,
		`{"errors":["check-and-set parameter set to -1 on existing entry"],"data":{}}`,
		conflict + strings.Repeat(" ", 2048), conflict + "{}",
	} {
		if issuerPolicyExists(strings.NewReader(body)) {
			t.Error("unrelated error was treated as a CAS conflict")
		}
	}
}

func TestKindIssuerPolicyReadback(t *testing.T) {
	const name, policy = "bao-test", "test-policy"
	for _, tc := range []struct {
		name, initial, firstWrite, after string
		wantCalls                        string
		ok                               bool
	}{
		{"create", "", "ok", "match", "GPG", true},
		{"same", "match", "", "", "G", true},
		{"conflict", "other", "", "", "G", false},
		{"replaced", "version", "", "", "G", false},
		{"write lost", "", "lost", "", "GPGPG", true},
		{"reply lost", "", "lost", "match", "GPG", true},
		{"changed after loss", "", "lost", "other", "GPG", false},
		{"no write permission", "", "denied", "match", "GP", false},
		{"bad TLS", "", "tls", "match", "GP", false},
		{"unavailable readback", "", "lost", "denied", "GPG", false},
		{"both lost", "", "twice", "", "GPGPG", false},
		{"unexpected empty on success", "", "ok", "", "GPG", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls string
			posts := 0
			b := baoClient{origin: "https://openbao.invalid", http: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/v1/sys/policies/acl/"+name || req.Header.Get("X-Vault-Token") != kindPKITestToken {
					t.Fatal("wrong issuer path or token")
				}
				reply := func(status int, data any) (*http.Response, error) {
					raw, err := json.Marshal(map[string]any{"data": data})
					if err != nil {
						t.Fatal(err)
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
				}
				switch req.Method {
				case http.MethodGet:
					calls += "G"
					got := tc.initial
					if posts == 1 {
						got = tc.after
					}
					if posts == 2 && tc.firstWrite != "twice" {
						got = "match"
					}
					record := kindPolicyFixture(name, policy)
					switch got {
					case "":
						return reply(404, nil)
					case "denied":
						return reply(403, nil)
					case "other":
						record["policy"] = "conflicting"
					case "version":
						record["version"] = 2
					}
					return reply(200, record)
				case http.MethodPost:
					calls += "P"
					posts++
					var fields map[string]any
					defer req.Body.Close()
					if json.NewDecoder(req.Body).Decode(&fields) != nil || len(fields) != 3 || fields["policy"] != policy || fields["cas"] != "-1" || fields["cas_required"] != true {
						t.Fatal("issuer write must be create-only")
					}
					if posts == 1 || tc.firstWrite == "twice" {
						switch tc.firstWrite {
						case "lost", "twice":
							return nil, io.ErrUnexpectedEOF
						case "denied":
							return reply(403, nil)
						case "tls":
							return nil, x509.UnknownAuthorityError{}
						}
					}
					return reply(204, nil)
				}
				t.Fatal("unexpected method")
				return nil, errors.New("unexpected")
			})}}
			err := b.ensureKindIssuerPolicy(t.Context(), kindPKITestToken, name, policy)
			if (err == nil) != tc.ok || calls != tc.wantCalls {
				t.Fatalf("calls=%s want=%s err=%v", calls, tc.wantCalls, err)
			}
			if err != nil && (strings.Contains(err.Error(), kindPKITestToken) || strings.Contains(err.Error(), policy)) {
				t.Fatal("error includes protected request")
			}
		})
	}
}

// The first write can finish after our absence check. The second CAS
// must not replace it, and the final read must still prove version 1.
func TestNativeKindIssuerPolicyLateCommit(t *testing.T) {
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
	const name, policy = "bao-test-issuer", "path \"test/fixture\" { capabilities = [\"read\"] }"
	transport := bao.http.Transport
	var calls string
	bao.http.Transport = authorizationReceiptTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/v1/sys/policies/acl/"+name {
			t.Fatal("unexpected ACL path")
		}
		if r.Method == http.MethodGet {
			calls += "G"
			if calls == "GPG" {
				return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
			}
		} else if r.Method == http.MethodPost {
			calls += "P"
		} else {
			t.Fatal("unexpected ACL method")
		}
		resp, err := transport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		if calls == "GP" {
			resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
				t.Fatal("unexpected create rejection")
			}
			return nil, io.ErrUnexpectedEOF
		}
		if calls == "GPGP" && resp.StatusCode != http.StatusBadRequest {
			t.Fatal("duplicate create-only CAS was not rejected")
		}
		return resp, nil
	})
	defer func() { bao.http.Transport = transport }()
	if err := bao.ensureKindIssuerPolicy(t.Context(), root, name, policy); err != nil {
		t.Fatal(err)
	}
	if calls != "GPGPG" {
		t.Fatalf("expected two guarded writes and a final read, got %s", calls)
	}
	if err := bao.ensureKindIssuerPolicy(t.Context(), root, name, policy); err != nil {
		t.Fatal(err)
	}
	if calls != "GPGPGG" {
		t.Fatal("repeat changed the confirmed record")
	}
}
