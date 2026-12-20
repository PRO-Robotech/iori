// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	fixtureImportDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fixtureImportSource = "registry.test:5443/iori/imports/release-1@" + fixtureImportDigest
	fixtureImportImage  = "zot.prt-zot.svc.cluster.local:5000/iori/apps/acc00000000000000001--" + reservationApp + "@" + fixtureImportDigest
	fixtureImportURL    = "/pipeline/v1/applications/" + reservationApp + ":importImage"
)

func TestImageImportCommandValidatesCoordinates(t *testing.T) {
	args := []string{"image", "import", "--app", "app/" + reservationApp, "--source", fixtureImportSource}
	cmd, err := parseCommand(append(args, "--profile", "selected", "--output", "json"))
	if err != nil || cmd.profile != "selected" || cmd.imageImport.applicationID != reservationApp || cmd.imageImport.digest != fixtureImportDigest {
		t.Fatalf("unexpected image import arguments: %v", err)
	}
	for _, tc := range []struct{ name, application, source string }{
		{"path escape", reservationApp + "%2F..", fixtureImportSource},
		{"wrong application kind", reservationEnv, fixtureImportSource},
		{"without port", reservationApp, strings.Replace(fixtureImportSource, ":5443", "", 1)},
		{"wrong port", reservationApp, strings.Replace(fixtureImportSource, ":5443", ":65536", 1)},
		{"alternate repository", reservationApp, strings.Replace(fixtureImportSource, "/imports/", "/apps/", 1)},
		{"nested repository", reservationApp, strings.Replace(fixtureImportSource, "/release-1@", "/nested/release-1@", 1)},
		{"tag", reservationApp, strings.Replace(fixtureImportSource, "@"+fixtureImportDigest, ":latest", 1)},
		{"scheme", reservationApp, "https://" + fixtureImportSource},
		{"managed destination", reservationApp, strings.Replace(fixtureImportSource, "registry.test:5443", imageImportRegistry, 1)},
		{"digest suffix", reservationApp, fixtureImportSource + "?unexpected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCommand([]string{"image", "import", "--app", tc.application, "--source", tc.source})
			if err == nil {
				t.Fatal("invalid address or source reached the import command")
			}
		})
	}
}

func TestImageImportCommandSubmitsTheSameRequestUntilPublished(t *testing.T) {
	var posts atomic.Int32
	var expectedBearer atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := io.ReadAll(r.Body)
		if err != nil || string(payload) != `{"source":"`+fixtureImportSource+`"}` || r.Method != http.MethodPost ||
			r.URL.RequestURI() != fixtureImportURL || len(r.Header.Values("Authorization")) != 1 ||
			r.Header.Get("Authorization") != "Bearer "+expectedBearer.Load().(string) ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cookie") != "" {
			t.Error("import changed the exact route, payload or primary authentication")
		}
		w.Header().Set("Content-Type", "application/json")
		if posts.Add(1) == 1 {
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"state":"pending"}`)
			return
		}
		fmt.Fprintf(w, `{"state":"published","image":%q}`, fixtureImportImage)
	}))
	t.Cleanup(server.Close)
	profile, private := configureImageImportFixture(t, server)
	bearer := saveImageImportFixtureCredential(t, profile, private, "2")
	expectedBearer.Store(bearer)

	args := []string{"image", "import", "--app", reservationApp, "--source", fixtureImportSource}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	if code := run(ctx, args, &stdout, &stderr); code != 0 || posts.Load() != 2 ||
		stdout.String() != `{"image":"`+fixtureImportImage+`"}`+"\n" || stderr.Len() != 0 {
		t.Fatalf("import did not return exactly one published image, exit %d, requests %d", code, posts.Load())
	}

	stdout.Reset()
	saveImageImportFixtureCredential(t, profile, private, "1")
	if code := run(ctx, args, &stdout, &stderr); code != 3 || posts.Load() != 2 || stdout.Len() != 0 {
		t.Fatal("an insufficient primary ACR reached the pipeline")
	}
	stderr.Reset()
	expectedBearer.Store(saveImageImportFixtureCredential(t, profile, private, "3"))
	if code := run(ctx, args, &stdout, &stderr); code != 0 || posts.Load() != 3 ||
		stdout.String() != `{"image":"`+fixtureImportImage+`"}`+"\n" || stderr.Len() != 0 {
		t.Fatal("the command did not accept a verified primary session at ACR 3")
	}
	stdout.Reset()
	t.Setenv("IORI_TOKEN_FILE", filepath.Join(t.TempDir(), "outside-credential"))
	if code := run(ctx, args, &stdout, &stderr); code != 3 || posts.Load() != 3 || stdout.Len() != 0 ||
		strings.Contains(stderr.String(), "outside-credential") || strings.Contains(stderr.String(), bearer) {
		t.Fatal("the command consulted or disclosed a file credential")
	}
}

func TestImageImportStopsAndSuppressesUnrecognizedResponses(t *testing.T) {
	const privateReply = "remote-private-reply"
	published := fmt.Sprintf(`{"state":"published","image":%q}`, fixtureImportImage)
	for _, tc := range []struct {
		name   string
		status int
		reply  string
		want   error
	}{
		{"authentication", http.StatusUnauthorized, privateReply, errImageImportAuth},
		{"permission", http.StatusForbidden, privateReply, errImageImportDenied},
		{"permanent", http.StatusUnprocessableEntity, privateReply, errImageImportRejected},
		{"redirect", http.StatusTemporaryRedirect, privateReply, nil},
		{"bad gateway", http.StatusBadGateway, privateReply, nil},
		{"limited", http.StatusTooManyRequests, privateReply, nil},
		{"pending with extra field", http.StatusAccepted, `{"state":"pending","image":""}`, errImageImportReply},
		{"pending with duplicate field", http.StatusAccepted, `{"state":"other","state":"pending"}`, errImageImportReply},
		{"unknown successful response", http.StatusOK, `{"state":"published","image":"" ,"secret":"` + privateReply + `"}`, errImageImportReply},
		{"different app", http.StatusOK, strings.Replace(published, reservationApp, "iap-0123456789abcdefh", 1), errImageImportReply},
		{"different digest", http.StatusOK, strings.Replace(published, "sha256:a", "sha256:b", 1), errImageImportReply},
		{"invalid account", http.StatusOK, strings.Replace(published, "acc00000000000000001", "acc-00000000000000001", 1), errImageImportReply},
		{"other registry", http.StatusOK, strings.Replace(published, imageImportRegistry, imageImportRegistry+".example", 1), errImageImportReply},
		{"oversized", http.StatusOK, published + strings.Repeat(" ", imageImportResponseLimit), errImageImportReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if posts.Add(1) > 1 {
					t.Error("unexpected follow-up request")
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "/untrusted-reply")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.reply)
			}))
			defer server.Close()
			const bearer = "fixture-private-bearer"
			options := imageImportOptions{applicationID: reservationApp, source: fixtureImportSource, digest: fixtureImportDigest}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			image, err := waitImageImport(ctx, server.Client().Transport.(*http.Transport), server.URL, bearer, options, time.Millisecond)
			if image != "" || err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || posts.Load() != 1 ||
				strings.Contains(err.Error(), privateReply) || strings.Contains(err.Error(), bearer) {
				t.Fatal("unexpected response escaped or triggered a follow-up request")
			}
		})
	}
}

func TestImageImportRetriesVerifiedServiceUnavailable(t *testing.T) {
	const (
		unavailable      = http.StatusServiceUnavailable
		pending          = http.StatusAccepted
		published        = http.StatusOK
		unavailableError = "Iori image publication returned HTTP 503"
		bearer           = "fixture-private-bearer"
	)
	for _, tc := range []struct {
		name      string
		statuses  []int
		wantImage string
		wantError string
	}{
		{"publishes on the third retry", []int{unavailable, unavailable, unavailable, published}, fixtureImportImage, ""},
		{"fourth unavailable response ends polling", []int{unavailable, unavailable, unavailable, unavailable}, "", unavailableError},
		{"pending does not reset retries", []int{unavailable, pending, unavailable, pending, unavailable, pending, unavailable}, "", unavailableError},
		{"permission denial ends polling", []int{unavailable, http.StatusForbidden}, "", errImageImportDenied.Error()},
		{"rate limit ends polling", []int{unavailable, http.StatusTooManyRequests}, "", "Iori image publication returned HTTP 429"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				payload, err := io.ReadAll(r.Body)
				if err != nil || string(payload) != "{\"source\":\""+fixtureImportSource+"\"}" ||
					r.Method != http.MethodPost || r.URL.RequestURI() != fixtureImportURL ||
					len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+bearer ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" ||
					r.Header.Get("Cookie") != "" {
					t.Error("poll changed the exact route, payload or primary authentication")
				}
				index := int(posts.Add(1)) - 1
				if index >= len(tc.statuses) {
					t.Error("unexpected follow-up request")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				status := tc.statuses[index]
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				switch status {
				case pending:
					fmt.Fprint(w, "{\"state\":\"pending\"}")
				case published:
					fmt.Fprintf(w, "{\"state\":\"published\",\"image\":%q}", fixtureImportImage)
				default:
					fmt.Fprint(w, "remote-private-reply")
				}
			}))
			defer server.Close()

			options := imageImportOptions{applicationID: reservationApp, source: fixtureImportSource, digest: fixtureImportDigest}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			image, err := waitImageImport(ctx, server.Client().Transport.(*http.Transport), server.URL, bearer, options, time.Millisecond)
			var errorText string
			if err != nil {
				errorText = err.Error()
			}
			if image != tc.wantImage || errorText != tc.wantError || int(posts.Load()) != len(tc.statuses) {
				t.Fatalf("unexpected image publication outcome after %d requests", posts.Load())
			}
		})
	}
}

func TestImageImportDoesNotRetryUnverifiedServiceUnavailable(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.InsecureSkipVerify = true

	options := imageImportOptions{applicationID: reservationApp, source: fixtureImportSource, digest: fixtureImportDigest}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	image, err := waitImageImport(ctx, transport, server.URL, "fixture", options, time.Millisecond)
	if image != "" || err == nil || err.Error() != "Iori image publication returned HTTP 503" || posts.Load() != 1 {
		t.Fatal("unverified TLS response triggered a retry")
	}
}

func TestImageImportDoesNotRetryTransportErrors(t *testing.T) {
	var dials atomic.Int32
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("private transport error")
	}}
	defer transport.CloseIdleConnections()

	options := imageImportOptions{applicationID: reservationApp, source: fixtureImportSource, digest: fixtureImportDigest}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	image, err := waitImageImport(ctx, transport, "https://registry.test", "fixture", options, time.Millisecond)
	if image != "" || err == nil || err.Error() != "cannot reach the configured Iori image publication endpoint over HTTPS" || dials.Load() != 1 {
		t.Fatal("transport failure escaped or triggered a retry")
	}
}

func TestImageImportCancelsWaitingForPublication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		reply  string
	}{
		{"pending", http.StatusAccepted, "{\"state\":\"pending\"}"},
		{"unavailable", http.StatusServiceUnavailable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.reply)
				w.(http.Flusher).Flush()
				started <- struct{}{}
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				select {
				case <-started:
					cancel()
				case <-ctx.Done():
				}
			}()
			options := imageImportOptions{applicationID: reservationApp, source: fixtureImportSource, digest: fixtureImportDigest}
			if image, err := waitImageImport(ctx, server.Client().Transport.(*http.Transport), server.URL, "fixture", options, time.Minute); image != "" ||
				!errors.Is(err, context.Canceled) || posts.Load() != 1 {
				t.Fatal("waiting for publication did not honor cancellation")
			}
		})
	}
}

func configureImageImportFixture(t *testing.T, server *httptest.Server) (profile, ed25519.PrivateKey) {
	t.Helper()
	directory := protectedFixtureDir(t)
	t.Setenv("XDG_CONFIG_HOME", directory)
	t.Setenv("XDG_STATE_HOME", directory)
	t.Setenv("IORI_PROFILE", "fixture")
	t.Setenv("IORI_TOKEN_FILE", "")
	if err := os.Unsetenv("IORI_TOKEN_FILE"); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(directory, "api.pem")
	key := filepath.Join(directory, "kaname.pem")
	writeFixture(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	writeFixture(t, key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	p := profile{
		APIURL: server.URL, PortalURL: "https://portal.example.test", CAFile: ca,
		Issuer: "https://kaname.example.test", Audience: server.URL, PortalClientID: "fixture-cli",
		Keys: []ioricred.KeyConfig{{ID: "test-key", Algorithm: "EdDSA", PEMFile: key}},
	}
	path, err := profilePath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	return p, private
}

func saveImageImportFixtureCredential(t *testing.T, p profile, key ed25519.PrivateKey, acr string) string {
	t.Helper()
	const user = "usr00000000000000001"
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Minute)
	token := signRegistrationFixture(t, key, p.Issuer, user, p.PortalClientID, acr, p.Audience, now.Add(-time.Second), expiry)
	raw, err := json.Marshal(storedCredential{
		APIOrigin: p.APIURL, PortalOrigin: p.PortalURL, AccessToken: token, SubjectID: "user:" + user, ClientID: p.PortalClientID, ExpiresAt: expiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	path, err := credentialPath("fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, path, raw)
	return token
}
