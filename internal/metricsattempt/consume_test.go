// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsattempt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConsumeChecksProofWindowAndInstallationBeforeIO(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.FenceAt = time.Now().Add(-5 * time.Second)
	c := newClient(t, cfg)
	c.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid proof reached OpenBao")
		return nil, io.ErrUnexpectedEOF
	})
	now, id := time.Now(), rand.Text()
	for _, tc := range []struct {
		name, installation, id string
		expiresAt              time.Time
		err                    error
	}{
		{"different installation", "other", id, now.Add(9 * time.Second), ErrInvalid},
		{"invalid request ID", cfg.InstallationID, "a" + id[1:], now.Add(9 * time.Second), ErrInvalid},
		{"expired", cfg.InstallationID, id, now.Add(-time.Nanosecond), nil},
		{"too close to expiry", cfg.InstallationID, id, now.Add(clockSkew), nil},
		{"before recovery fence", cfg.InstallationID, id, c.acceptAfter, nil},
		{"lifetime too long", cfg.InstallationID, id, now.Add(time.Minute), ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ok, err := c.Consume(t.Context(), tc.installation, tc.id, tc.expiresAt); ok || !errors.Is(err, tc.err) {
				t.Fatalf("Consume = %v, %v", ok, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := c.Consume(ctx, cfg.InstallationID, id, now.Add(9*time.Second)); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("canceled Consume = %v, %v", ok, err)
	}
}

func TestConsumeWritesOnlyDigestAndPrunesExpiredEntries(t *testing.T) {
	cfg := fixtureConfig(t)
	c := newClient(t, cfg)
	requestID := rand.Text()
	now := time.Now()
	expiresAt := now.Add(7 * time.Second)
	newDigest := sha256.Sum256([]byte(requestID))
	newKey := hex.EncodeToString(newDigest[:])
	live, recent, expired := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	entries := map[string]int64{live: now.Add(5 * time.Second).UnixMilli(), recent: now.Add(-10 * time.Millisecond).UnixMilli(), expired: now.Add(-2 * clockSkew).UnixMilli()}
	read, written := 0, 0
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != c.paths[newDigest[0]%shardCount] || r.Header.Get("X-Vault-Token") == "" ||
			r.URL.RawQuery != "" || strings.Contains(r.URL.String(), requestID) {
			t.Fatal("request escaped the installed shard")
		}
		if r.Method == http.MethodGet {
			read++
			return testReply(http.StatusOK, readReply(t, 2, entries, c.metadata)), nil
		}
		written++
		raw, err := io.ReadAll(r.Body)
		if err != nil || bytes.Contains(raw, []byte(requestID)) || r.GetBody != nil {
			t.Fatal("write contained a raw ID or permitted a transport replay")
		}
		var request struct {
			Options map[string]int64            `json:"options"`
			Data    map[string]map[string]int64 `json:"data"`
		}
		if json.Unmarshal(raw, &request) != nil || len(request.Options) != 1 || request.Options["cas"] != 2 || len(request.Data) != 1 {
			t.Fatal("write did not use the observed CAS version")
		}
		updated := request.Data["entries"]
		if len(updated) != 3 || updated[live] != entries[live] || updated[recent] != entries[recent] ||
			updated[newKey] < expiresAt.UnixMilli() || updated[newKey] > expiresAt.UnixMilli()+1 {
			t.Fatal("write did not preserve live digests and record the new expiry")
		}
		return testReply(http.StatusOK, writeReply(t, 3, c.metadata)), nil
	})
	if ok, err := c.Consume(t.Context(), cfg.InstallationID, requestID, expiresAt); !ok || err != nil || read != 1 || written != 1 {
		t.Fatalf("Consume = %v, %v after %d reads and %d writes", ok, err, read, written)
	}
}

func TestConsumeRetriesOnlyRecognizedCASConflict(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"verified conflict", `{"errors":["check-and-set parameter did not match the current version"]}`, true},
		{"unrecognized error", `{"errors":["could not store value"]}`, false},
		{"ambiguous conflict", `{"errors":["check-and-set parameter did not match the current version","unknown result"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			c := newClient(t, cfg)
			writes := 0
			c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					if writes == 0 {
						return testReply(http.StatusOK, readReply(t, 1, map[string]int64{}, c.metadata)), nil
					}
					return testReply(http.StatusOK, readReply(t, 2, map[string]int64{strings.Repeat("a", 64): time.Now().UnixMilli()}, c.metadata)), nil
				}
				writes++
				if writes == 1 {
					return testReply(http.StatusBadRequest, tc.body), nil
				}
				return testReply(http.StatusOK, writeReply(t, 3, c.metadata)), nil
			})
			ok, err := c.Consume(t.Context(), cfg.InstallationID, rand.Text(), time.Now().Add(8*time.Second))
			if tc.want && (!ok || err != nil || writes != 2) || !tc.want && (ok || !errors.Is(err, ErrUnavailable) || writes != 1) {
				t.Fatalf("Consume = %v, %v after %d writes", ok, err, writes)
			}
		})
	}
}

func TestConsumeFailsClosedForMissingCorruptOrFullShard(t *testing.T) {
	cfg := fixtureConfig(t)
	metadata := ShardMetadata(cfg.InstallationID, cfg.Generation, cfg.FenceAt)
	changed := ShardMetadata(cfg.InstallationID, cfg.Generation, cfg.FenceAt.Add(time.Nanosecond))
	full := make(map[string]int64, shardCapacity)
	for i := range shardCapacity {
		full[fmt.Sprintf("%064x", i)] = time.Now().Add(8 * time.Second).UnixMilli()
	}
	for _, tc := range []struct {
		name, body string
		status     int
		err        error
	}{
		{"missing", `{"errors":[]}`, http.StatusNotFound, ErrUnavailable},
		{"revoked", `{"errors":["permission denied"]}`, http.StatusForbidden, ErrPermissionDenied},
		{"duplicate version", `{"data":{"data":{"entries":{}},"metadata":{"version":7,"version":1,"deletion_time":"","destroyed":false}}}`, http.StatusOK, ErrUnavailable},
		{"missing profile binding", readReply(t, 1, map[string]int64{}, nil), http.StatusOK, ErrUnavailable},
		{"mismatched fence", readReply(t, 1, map[string]int64{}, changed), http.StatusOK, ErrUnavailable},
		{"unexpected empty", readReply(t, 2, map[string]int64{}, metadata), http.StatusOK, ErrUnavailable},
		{"oversized", strings.Repeat(" ", maxKVBody+1), http.StatusOK, ErrUnavailable},
		{"capacity", readReply(t, 2, full, metadata), http.StatusOK, ErrCapacity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClient(t, cfg)
			c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet {
					t.Fatal("unavailable shard was written")
				}
				return testReply(tc.status, tc.body), nil
			})
			if ok, err := c.Consume(t.Context(), cfg.InstallationID, rand.Text(), time.Now().Add(8*time.Second)); ok || !errors.Is(err, tc.err) {
				t.Fatalf("Consume = %v, %v", ok, err)
			}
		})
	}
}

func TestConsumeRejectsCASAcknowledgmentForDifferentProfile(t *testing.T) {
	cfg := fixtureConfig(t)
	c := newClient(t, cfg)
	changed := ShardMetadata(cfg.InstallationID, uuid.NewString(), cfg.FenceAt)
	reads, writes := 0, 0
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			reads++
			return testReply(http.StatusOK, readReply(t, 1, map[string]int64{}, c.metadata)), nil
		}
		writes++
		return testReply(http.StatusOK, writeReply(t, 2, changed)), nil
	})
	ok, err := c.Consume(t.Context(), cfg.InstallationID, rand.Text(), time.Now().Add(MaxProofLifetime))
	if ok || !errors.Is(err, ErrUnavailable) || reads != 1 || writes != 1 {
		t.Fatalf("Consume = %v, %v after %d reads and %d writes", ok, err, reads, writes)
	}
}

func fixtureConfig(t *testing.T) Config {
	t.Helper()
	path := filepath.Join(privateFixtureDirectory(t), "agent-token")
	if err := os.WriteFile(path, []byte("hvs."+rand.Text()), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentToken(path); err != nil {
		t.Fatalf("could not read owner-only fixture token at %s: %v", path, err)
	}
	return Config{
		InstallationID: "fixture-installation", Generation: uuid.NewString(), Origin: "https://bao.example",
		FenceAt: time.Now().Add(-time.Minute), AgentTokenFile: path,
		ServerSPKISHA256: [sha256.Size]byte{1}, LoadTLS: func() (*tls.Config, error) { return nil, ErrUnavailable },
	}
}

func privateFixtureDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)
	return c
}

func testReply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)),
		Header: http.Header{"Content-Type": {"application/json"}},
	}
}

func readReply(t *testing.T, version int64, entries map[string]int64, metadata map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"data":{"data":{"entries":%s},"metadata":%s}}`, raw, versionReply(t, version, metadata))
}

func versionReply(t *testing.T, version int64, metadata map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"deletion_time": "", "destroyed": false, "version": version, "custom_metadata": metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func writeReply(t *testing.T, version int64, metadata map[string]string) string {
	t.Helper()
	return `{"data":` + versionReply(t, version, metadata) + `}`
}
