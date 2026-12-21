// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const kvUpgradeReply = `{"errors":["` + kvUpgradeMessage + `"]}`

func TestKVConfigRetriesOnlyTheNativeUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		body    string
		success bool
	}{
		{"one upgrade", 400, kvUpgradeReply, true},
		{"other 400", 400, `{"errors":["invalid mount"]}`, false},
		{"no alias by prefix", 400, strings.Replace(kvUpgradeReply, "shortly.", "shortly. other error", 1), false},
		{"additional fields", 400, strings.Replace(kvUpgradeReply, "{", `{"data":null,`, 1), false},
		{"two reasons", 400, strings.Replace(kvUpgradeReply, "]", `,"unauthorized"]`, 1), false},
		{"truncated", 400, kvUpgradeReply[:len(kvUpgradeReply)-1], false},
		{"duplicate errors", 400, strings.Replace(kvUpgradeReply, "{", `{"errors":[],`, 1), false},
		{"oversize", 400, kvUpgradeReply + strings.Repeat(" ", 2048), false},
		{"denied", 403, kvUpgradeReply, false},
		{"unavailable", 503, kvUpgradeReply, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/mounted/config" {
					t.Error("a retry changed method or path")
				}
				if reads.Add(1) == 1 {
					w.WriteHeader(tt.status)
					io.WriteString(w, tt.body)
					return
				}
				io.WriteString(w, `{"data":{"cas_required":true}}`)
			}))
			defer server.Close()
			b := baoClient{server.URL, server.Client()}
			config, err := b.readKVConfig(t.Context(), "", "mounted/config")
			if tt.success {
				if err != nil || config["cas_required"] != true || reads.Load() != 2 {
					t.Fatalf("read after upgrade: %v (%d reads)", err, reads.Load())
				}
			} else if err == nil || config != nil || reads.Load() != 1 || strings.Contains(err.Error(), tt.body) {
				t.Fatalf("permanent failure was ignored, leaked or retried: %v (%d reads)", err, reads.Load())
			}
		})
	}
}

func TestKVConfigNeverReplaysTheBootstrapWrite(t *testing.T) {
	var mounts, writes, reads atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/sys/mounts") && r.Method == http.MethodGet:
			if mounts.Load() == 0 {
				fmt.Fprint(w, `{"data":{}}`)
				return
			}
			fmt.Fprint(w, `{"data":{"db-migration/":{"local":false,"type":"kv","accessor":"kv_0123abcd","options":{"version":"2"}}}}`)
		case strings.HasSuffix(path, "/sys/mounts/db-migration") && r.Method == http.MethodPost:
			mounts.Add(1)
			w.WriteHeader(204)
		case strings.HasSuffix(path, "/db-migration/config") && r.Method == http.MethodPost:
			writes.Add(1)
			w.WriteHeader(204)
		case strings.HasSuffix(path, "/db-migration/config") && r.Method == http.MethodGet:
			switch reads.Add(1) {
			case 1, 2, 4:
				w.WriteHeader(400)
				fmt.Fprint(w, kvUpgradeReply)
			case 3:
				fmt.Fprint(w, `{"data":{"cas_required":false,"max_versions":0,"delete_version_after":"0s"}}`)
			default:
				fmt.Fprint(w, `{"data":{"cas_required":true,"max_versions":1,"delete_version_after":"0s"}}`)
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, path)
			w.WriteHeader(403)
		}
	}))
	defer s.Close()
	client := databaseEnrollmentClient{baoClient: baoClient{s.URL, s.Client()}}
	for range 2 {
		if err := client.installCNPGMigrationStagingKV(t.Context(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	if mounts.Load() != 1 || writes.Load() != 1 || reads.Load() != 6 {
		t.Fatalf("mounts=%d writes=%d reads=%d", mounts.Load(), writes.Load(), reads.Load())
	}
}

func TestKVConfigHonorsCancellationAndDoesNotInterpretUpgradeAsMissing(t *testing.T) {
	for _, tt := range []struct {
		name       string
		blockRetry bool
	}{
		{name: "during backoff"},
		{name: "during retry read", blockRetry: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempts := 0
				transport := kvConfigTransport(func(r *http.Request) (*http.Response, error) {
					attempts++
					if tt.blockRetry && attempts == 3 {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					return &http.Response{
						StatusCode: http.StatusBadRequest,
						Body:       io.NopCloser(strings.NewReader(kvUpgradeReply)),
					}, nil
				})
				b := baoClient{origin: "https://openbao.example", http: &http.Client{Transport: transport}}
				if record, err := b.readDatabaseEnrollmentRecord(t.Context(), "", "unrelated/config"); record != nil || !errors.Is(err, errKVUpgrade) || attempts != 1 {
					t.Fatalf("ordinary read returned record=%v error=%v after %d attempts", record, err, attempts)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
				defer cancel()
				if record, err := b.readKVConfig(ctx, "", "mounted/config"); record != nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("read after upgrade returned record=%v error=%v after %d attempts", record, err, attempts)
				}
				if attempts < 3 || (tt.blockRetry && attempts != 3) {
					t.Fatalf("expected an upgrade response followed by a retry, got %d total attempts", attempts)
				}
			})
		})
	}
}

type kvConfigTransport func(*http.Request) (*http.Response, error)

func (f kvConfigTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
