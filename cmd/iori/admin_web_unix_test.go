//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type webReaderFixture struct {
	view            *ioriv1.EnvironmentView
	current         *ioriv1.RevisionStatus
	denied, revoked bool
	reads           int
	readStatus      func(int, *ioriv1.RevisionStatus)
}

func (f *webReaderFixture) GetEnvironment(_ context.Context, id string) (*ioriv1.EnvironmentView, ioriclient.ResponseMeta, error) {
	if f.denied || id != f.view.Environment.Id {
		return nil, ioriclient.ResponseMeta{}, errors.New("denied")
	}
	return f.view, ioriclient.ResponseMeta{}, nil
}

func (f *webReaderFixture) GetRevisionStatus(_ context.Context, id string, revision *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
	f.reads++
	if (f.revoked && f.reads > 1) || id != f.view.Environment.Id || revision == nil || *revision != 2 {
		return nil, ioriclient.ResponseMeta{}, errors.New("access changed")
	}
	if f.readStatus != nil {
		f.readStatus(f.reads, f.current)
	}
	return f.current, ioriclient.ResponseMeta{}, nil
}

func webFixture() *webReaderFixture {
	env := &ioriv1.Environment{Id: "ien-0123456789abcdefg", AccountId: "acc0123456789abcdefg", ProjectId: "prj0123456789abcdefg", ApplicationId: "iap-0123456789abcdefg", Registration: "confirmed"}
	port := int32(8080)
	revision, desired := int64(2), int64(2)
	return &webReaderFixture{view: &ioriv1.EnvironmentView{Environment: env, Current: &ioriv1.SpecSnapshot{Revision: 2, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{
		{ComponentId: "app", Kind: "web", ContainerPort: &port, ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: port}},
	}}}}, current: &ioriv1.RevisionStatus{Address: &ioriv1.EnvironmentAddress{AccountId: env.AccountId, ProjectId: env.ProjectId, ApplicationId: env.ApplicationId, EnvironmentId: env.Id},
		Revision: &revision, DesiredRevision: &desired, CurrentAssignmentGeneration: proto.Int64(3), State: "ready", Result: "ready"}}
}

const adminWebHost = "iori-web-bf6324f9dc58e6675e7c3003eb045de8.prt-envoy.svc.cluster.local"

func TestAdminWebCheck(t *testing.T) {
	for _, test := range []string{"live", "redirect", "over-limit", "revoked", "superseded", "different-address", "pending", "extra-san", "untrusted", "failed"} {
		t.Run(test, func(t *testing.T) {
			f := webFixture()
			switch test {
			case "revoked":
				f.revoked = true
			case "superseded":
				*f.current.DesiredRevision = 3
			case "different-address":
				f.current.Address.AccountId = "acc0123456789abcdefh"
			case "pending":
				f.current.State = "reconciling"
			}
			names := []string{adminWebHost}
			if test == "extra-san" {
				names = append(names, "another.test")
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			pair := closeCertificate(t, template, template, nil)
			var calls atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.RequestURI != "/ready" || r.Host != adminWebHost || r.TLS.ServerName != adminWebHost || len(r.TLS.PeerCertificates) > 0 ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("wrong application request or credentials")
				}
				switch test {
				case "redirect":
					http.Redirect(w, r, "https://other.invalid/secret", 302)
				case "failed":
					http.Error(w, "private-response", 503)
				case "over-limit":
					fmt.Fprint(w, strings.Repeat("x", (64<<10)+1))
				default:
					fmt.Fprint(w, "private-response")
				}
			}))
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()
			tr, err := ioriclient.NewSingleExchangeTransport("")
			if err != nil || tr.Proxy != nil || len(tr.TLSClientConfig.Certificates) != 0 {
				t.Fatal("unsafe transport", err)
			}
			defer tr.CloseIdleConnections()
			tr.TLSClientConfig.RootCAs = x509.NewCertPool()
			if test != "untrusted" {
				tr.TLSClientConfig.RootCAs.AddCert(pair.Leaf)
			}
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != adminWebHost+":443" {
					t.Error("unexpected origin")
					return nil, errors.New("unexpected origin")
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			got, err := checkAdminWeb(t.Context(), f, tr, adminWebOptions{envID: f.view.Environment.Id})
			if test == "live" {
				body, _ := json.Marshal(got)
				if err != nil || f.reads != 2 || string(body) != `{"url":"https://`+adminWebHost+`/ready","revision":"2","httpStatus":200}` {
					t.Fatalf("%s %v", body, err)
				}
			} else if err == nil || got != (adminWebResult{}) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("misleading or disclosing response %+v %v", got, err)
			}
			wantCalls := int32(1)
			switch test {
			case "untrusted", "extra-san", "superseded", "different-address", "pending":
				wantCalls = 0
			}
			if calls.Load() != wantCalls {
				t.Fatalf("application requests %d, want %d", calls.Load(), wantCalls)
			}
		})
	}
}

func TestAdminWebRejectBeforeDial(t *testing.T) {
	for _, test := range []string{"denied", "worker", "draft", "port", "component", "//other", "/../ready", "/./ready", "/path?token", "/path#fragment", "/%2F", "/\\host", "/\r\n", strings.Repeat("/", 513)} {
		f := webFixture()
		app := f.view.Current.Spec.Components[0]
		switch test {
		case "denied":
			f.denied = true
		case "worker":
			app.Kind = "worker"
		case "draft":
			f.view.Environment.Registration = "pending"
		case "port":
			app.ReadinessProbe.Port++
		case "component":
			app.ComponentId = "other"
		default:
			app.ReadinessProbe.Path = test
		}
		// A nil transport makes an accidental network attempt fail this test.
		if _, err := checkAdminWeb(t.Context(), f, nil, adminWebOptions{envID: f.view.Environment.Id}); err == nil || f.reads != 0 {
			t.Fatalf("accepted %q", test)
		}
	}
	for _, args := range [][]string{
		{"--url", "https://other.invalid"},
		{"--host", "other.invalid"},
		{"--notes-token", "private-response"},
		{"--notes-token-file", "notes-token"},
		{"--component", "web", "--notes-token-file", "../token"},
		{"--component", "web", "--component", "other"},
	} {
		var out bytes.Buffer
		cmd := append([]string{"check", "--env", "ien-0123456789abcdefg"}, args...)
		if code := runAdminWeb(t.Context(), cmd, io.Discard, &out); code != 2 || strings.TrimSpace(out.String()) != adminWebUsage {
			t.Fatalf("unexpected option accepted or echoed: %s", args[0])
		}
	}
}

func TestAdminWebMarkerArguments(t *testing.T) {
	fixture := webFixture()
	base := []string{"check", "--env", "env/" + fixture.view.Environment.Id}
	for _, tail := range [][]string{
		{"--expect-marker", "staging"},
		{"--component", "app", "--expect-marker"},
		{"--component", "app", "--expect-marker", ""},
		{"--component", "app", "--expect-marker", "\u2003 "},
		{"--component", "app", "--expect-marker", "private-response\u0085"},
		{"--component", "app", "--expect-marker", "private-response\xff"},
		{"--component", "app", "--expect-marker", strings.Repeat("é", 64) + "x"},
		{"--component", "app", "--expect-marker", "blue", "--expect-marker", "green"},
	} {
		var out, diag bytes.Buffer
		cmd := slices.Concat(base, tail)
		if code := runAdminWeb(t.Context(), cmd, &out, &diag); code != 2 || out.Len() != 0 || strings.TrimSpace(diag.String()) != adminWebUsage {
			t.Fatal("accepted invalid arguments or returned an unexpected diagnostic")
		}
	}
	want := strings.Repeat("é", 64)
	options, ok := parseAdminWeb(slices.Concat(base, []string{"--component", "app", "--expect-marker", want}))
	if !ok || options.expectMarker != want || options.envID != fixture.view.Environment.Id {
		t.Fatal("a valid 128-byte label was rejected")
	}
	if result, err := checkAdminWeb(t.Context(), fixture, nil, options); result != (adminWebResult{}) || err == nil ||
		!strings.Contains(err.Error(), "/readyz") || fixture.reads != 0 {
		t.Fatal("a probe other than /readyz must fail before resolving the route")
	}
}

func TestAdminWebReadinessMarker(t *testing.T) {
	const expected = "expected-public-label"
	const received = "received-public-label"
	const valid = `{"marker":"` + expected + `","status":"ready"}`
	for _, tc := range []struct {
		name, body, diagnostic string
		status                 int
	}{
		{name: "matched", body: valid + "\n"},
		{name: "changed", body: `{"status":"ready","marker":"` + received + `"}`, diagnostic: "does not match"},
		{name: "missing-marker", body: `{"status":"ready"}`, diagnostic: "invalid Notes /readyz"},
		{name: "not-ready", body: `{"status":"not ready","marker":"` + expected + `"}`, diagnostic: "invalid Notes /readyz"},
		{name: "extra-field", body: `{"status":"ready","marker":"` + expected + `","extra":"private-response"}`, diagnostic: "invalid Notes /readyz"},
		{name: "duplicate-marker", body: `{"status":"ready","marker":"` + expected + `","mark\u0065r":"` + expected + `"}`, diagnostic: "invalid Notes /readyz"},
		{name: "duplicate-status", body: `{"status":"ready","marker":"` + expected + `","status":"ready"}`, diagnostic: "invalid Notes /readyz"},
		{name: "wrong-case", body: `{"Status":"ready","marker":"` + expected + `"}`, diagnostic: "invalid Notes /readyz"},
		{name: "null-marker", body: `{"status":"ready","marker":null}`, diagnostic: "invalid Notes /readyz"},
		{name: "invalid-utf8", body: `{"status":"ready","marker":"` + "\xff" + `"}`, diagnostic: "invalid Notes /readyz"},
		{name: "control", body: `{"status":"ready","marker":"` + expected + `\u0000"}`, diagnostic: "invalid Notes /readyz"},
		{name: "malformed", body: valid[:len(valid)-1], diagnostic: "invalid Notes /readyz"},
		{name: "trailing-data", body: valid + "private-response", diagnostic: "invalid Notes /readyz"},
		{name: "multiple-objects", body: valid + " " + valid, diagnostic: "invalid Notes /readyz"},
		{name: "not-ok", body: valid, status: http.StatusAccepted, diagnostic: "invalid Notes /readyz"},
		{name: "over-limit", body: valid + strings.Repeat(" ", 64<<10), diagnostic: "exceeded 64 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := webFixture()
			fixture.view.Current.Spec.Components[0].ReadinessProbe.Path = "/readyz"
			var requests atomic.Int32
			tr := adminWebTestTransport(t, adminWebHost, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || r.RequestURI != "/readyz" || r.Header.Get("Authorization") != "" {
					t.Error("unexpected request during marker check")
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				fmt.Fprint(w, tc.body)
			}, false)
			result, err := checkAdminWeb(t.Context(), fixture, tr, adminWebOptions{
				envID: fixture.view.Environment.Id, componentID: "app", expectMarker: expected,
			})
			if requests.Load() != 1 {
				t.Fatalf("expected only one readiness request, got %d", requests.Load())
			}
			if tc.diagnostic == "" {
				body, _ := json.Marshal(result)
				want := `{"url":"https://` + adminWebHost + `/readyz","revision":"2","httpStatus":200,"markerMatched":true}`
				if err != nil || string(body) != want || fixture.reads != 2 {
					t.Fatalf("unexpected match result %s, error %v, status reads %d", body, err, fixture.reads)
				}
				return
			}
			if err == nil || result != (adminWebResult{}) || !strings.Contains(err.Error(), tc.diagnostic) ||
				strings.Contains(err.Error(), expected) || strings.Contains(err.Error(), received) || strings.Contains(err.Error(), "private-response") {
				t.Fatal("expected an error with no application response or label values")
			}
		})
	}
}

const adminExplicitWebHost = "demo-notes.prt-envoy.svc.cluster.local"

func webExplicitRoute(f *webReaderFixture, componentID, rawURL string) {
	app := f.view.Current.Spec.Components[0]
	app.ComponentId = componentID
	app.ReadinessProbe.Path = "/readyz"
	app.Route = &ioriv1.ExternalRef{Id: "notes-route", Version: "1"}
	observed := &ioriv1.UserObservation{SpecRevision: 2, AssignmentGeneration: 3, Components: []*ioriv1.ComponentStatus{{
		ComponentId: componentID, Kind: "web", State: "ready", VerifiedEndpoint: proto.String(rawURL),
		Route: &ioriv1.RouteStatus{State: "current", ServingRevisions: []int64{2}},
	}}}
	f.current.LastObservation = observed
	f.current.LastVerified = proto.CloneOf(observed)
	f.current.LatestServingObservations = []*ioriv1.RouteServingObservation{{
		Ref: proto.CloneOf(app.Route), ReportedRevision: 2, AssignmentGeneration: 3,
		ActiveDestinationCount: proto.Int32(1), UnattributedDestinationCount: proto.Int32(0), ServingRevisions: []int64{2}, Fresh: proto.Bool(true),
	}}
}

func TestAdminWebAuthorizedExplicitRoute(t *testing.T) {
	const url = "https://" + adminExplicitWebHost
	for _, test := range []struct {
		name, address, component string
		edit                     func(*webReaderFixture)
		wantHint                 string
	}{
		{name: "scheme", address: "http://" + adminExplicitWebHost, wantHint: "route profile"},
		{name: "foreign-host", address: "https://external.invalid/readyz", wantHint: "route profile"},
		{name: "different-namespace", address: "https://internal.prt-iori.svc.cluster.local/readyz", wantHint: "route profile"},
		{name: "userinfo", address: "https://user@" + adminExplicitWebHost, wantHint: "route profile"},
		{name: "dns-trick", address: "https://" + adminExplicitWebHost + ".external.invalid", wantHint: "route profile"},
		{name: "port", address: url + ":8443", wantHint: "route profile"},
		{name: "query", address: url + "/readyz?token=private-response", wantHint: "route profile"},
		{name: "different-path", address: url + "/other", wantHint: "route profile"},
		{name: "missing-ref", address: url, edit: func(f *webReaderFixture) { f.current.LatestServingObservations = nil }, wantHint: "no unique"},
		{name: "missing-version", address: url, edit: func(f *webReaderFixture) { f.view.Current.Spec.Components[0].Route.Version = "" }, wantHint: "no unique"},
		{name: "wrong-version", address: url, edit: func(f *webReaderFixture) { f.current.LatestServingObservations[0].Ref.Version = "2" }, wantHint: "no unique"},
		{name: "stale", address: url, edit: func(f *webReaderFixture) { *f.current.LatestServingObservations[0].Fresh = false }, wantHint: "no unique"},
		{name: "mixed", address: url, edit: func(f *webReaderFixture) { f.current.LatestServingObservations[0].ServingRevisions = []int64{1, 2} }, wantHint: "no unique"},
		{name: "duplicate-route", address: url, edit: func(f *webReaderFixture) {
			f.current.LatestServingObservations = append(f.current.LatestServingObservations, f.current.LatestServingObservations[0])
		}, wantHint: "no unique"},
		{name: "mismatching-verified", address: url, edit: func(f *webReaderFixture) {
			*f.current.LastVerified.Components[0].VerifiedEndpoint = "https://other" + adminWebHostSuffix
		}, wantHint: "no unique"},
		{name: "ambiguous-components", address: url, edit: func(f *webReaderFixture) {
			f.view.Current.Spec.Components = append(f.view.Current.Spec.Components, &ioriv1.ComponentSpec{ComponentId: "other", Kind: "web"})
		}, wantHint: "--component COMPONENT_ID"},
		{name: "unknown-component", address: url, component: "other", wantHint: "No matching web component"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := webFixture()
			webExplicitRoute(f, "web", test.address)
			if test.edit != nil {
				test.edit(f)
			}
			result, err := checkAdminWeb(t.Context(), f, nil, adminWebOptions{envID: f.view.Environment.Id, componentID: test.component})
			if err == nil || !strings.Contains(err.Error(), test.wantHint) || strings.Contains(err.Error(), "private-response") || result != (adminWebResult{}) {
				t.Fatalf("unexpected check result %+v %v", result, err)
			}
		})
	}
}

func TestAdminWebExampleNotes(t *testing.T) {
	const token = "unit-test-app-token"
	const noteID = "ABCDEFGHIJKLMNO234567PQRST"
	for _, test := range []string{"legacy-notes", "explicit-readiness", "explicit-notes", "marker-match", "marker-change", "change-after-readiness", "bad-write-reply", "bad-read-reply", "redirect-write", "redirect-read", "extra-san-on-write"} {
		t.Run(test, func(t *testing.T) {
			fixture := webFixture()
			var host, component string
			if test == "legacy-notes" {
				host, component = adminWebHost, "app"
				fixture.view.Current.Spec.Components[0].ReadinessProbe.Path = "/readyz"
			} else {
				host, component = adminExplicitWebHost, "web"
				webExplicitRoute(fixture, component, "https://"+host+"/")
				if test != "explicit-readiness" {
					fixture.view.Current.Spec.Components = append(fixture.view.Current.Spec.Components, &ioriv1.ComponentSpec{ComponentId: "other", Kind: "web"})
				}
			}
			if test == "change-after-readiness" {
				fixture.readStatus = func(read int, status *ioriv1.RevisionStatus) {
					if read == 2 {
						changed := "https://changed" + adminWebHostSuffix
						*status.LastObservation.Components[0].VerifiedEndpoint = changed
						*status.LastVerified.Components[0].VerifiedEndpoint = changed
					}
				}
			}
			var readiness, writes, reads atomic.Int32
			var written atomic.Value
			tr := adminWebTestTransport(t, host, func(w http.ResponseWriter, r *http.Request) {
				if r.Host != host || r.TLS.ServerName != host || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("unexpected application request")
				}
				switch {
				case r.Method == "GET" && r.RequestURI == "/readyz" && r.Header.Get("Authorization") == "":
					readiness.Add(1)
					fmt.Fprint(w, `{"status":"ready","marker":"demo"}`)
				case r.Method == "POST" && r.RequestURI == "/notes" && r.Header.Get("Authorization") == "Bearer "+token:
					writes.Add(1)
					if test == "redirect-write" {
						http.Redirect(w, r, "https://external.invalid/", http.StatusTemporaryRedirect)
						return
					}
					var note adminWebNote
					if json.NewDecoder(r.Body).Decode(&note) != nil || !strings.HasPrefix(note.Text, "Iori web check ") || r.Header.Get("Content-Type") != "application/json" {
						t.Error("unexpected note input")
					}
					note.ID = noteID
					if test == "bad-write-reply" {
						note.ID = "../../private-response"
					}
					written.Store(note)
					w.Header().Set("Location", "https://external.invalid/")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(note)
				case r.Method == "GET" && r.RequestURI == "/notes/"+noteID && r.Header.Get("Authorization") == "":
					reads.Add(1)
					if test == "redirect-read" {
						http.Redirect(w, r, "https://external.invalid/", http.StatusFound)
						return
					}
					note := written.Load().(adminWebNote)
					if test == "bad-read-reply" {
						note.Text = "private-response"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"marker": "demo", "note": note})
				default:
					t.Error("unexpected method, path or application token")
					w.WriteHeader(http.StatusBadRequest)
				}
			}, test == "extra-san-on-write")
			workspace := protectedTestDirectory(t)
			if err := os.WriteFile(filepath.Join(workspace, "notes-token"), []byte(token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, workspace)
			options := adminWebOptions{envID: fixture.view.Environment.Id}
			if test != "explicit-readiness" {
				options.componentID, options.notesTokenFile = component, "notes-token"
			}
			switch test {
			case "marker-match":
				options.expectMarker = "demo"
			case "marker-change":
				options.expectMarker = "different-marker"
			}
			result, err := checkAdminWeb(ctx, fixture, tr, options)
			wantWrites, wantReads, wantStatus := int32(0), int32(0), 2
			switch test {
			case "legacy-notes", "explicit-notes", "marker-match":
				wantWrites, wantReads, wantStatus = 1, 1, 3
				if result.NoteID != noteID || result.NoteRef != written.Load().(adminWebNote).reference() || result.MarkerMatched != (test == "marker-match") {
					t.Fatalf("note ID missing %+v %v", result, err)
				}
			case "marker-change":
				if err == nil || !strings.Contains(err.Error(), "does not match") || strings.Contains(err.Error(), options.expectMarker) || strings.Contains(err.Error(), "demo") {
					t.Fatal("expected a marker mismatch with no label values")
				}
			case "bad-write-reply", "redirect-write":
				wantWrites = 1
			case "bad-read-reply", "redirect-read":
				wantWrites, wantReads = 1, 1
			}
			if test == "explicit-readiness" {
				if result.NoteID != "" || err != nil {
					t.Fatalf("unexpected readiness result %+v %v", result, err)
				}
			} else if test != "legacy-notes" && test != "explicit-notes" && test != "marker-match" && (err == nil || result != (adminWebResult{}) ||
				strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "private-response")) {
				t.Fatalf("unexpected failure %+v %v", result, err)
			}
			if err == nil && (fixture.reads != wantStatus || result.URL != "https://"+host+"/readyz" || result.HTTPStatus != 200) {
				t.Fatalf("unexpected success %+v, status reads %d", result, fixture.reads)
			}
			if readiness.Load() != 1 || writes.Load() != wantWrites || reads.Load() != wantReads {
				t.Fatalf("readiness=%d creates=%d reads=%d", readiness.Load(), writes.Load(), reads.Load())
			}
		})
	}
}

func TestAdminWebReadSavedNote(t *testing.T) {
	saved := adminWebNote{ID: "ABCDEFGHIJKLMNO234567PQRST", Text: "Iori web check private-response"}
	for _, test := range []string{"ok", "with-marker", "changed-id", "changed-content", "missing", "redirect", "assignment-change"} {
		t.Run(test, func(t *testing.T) {
			f := webFixture()
			f.view.Current.Spec.Components[0].ReadinessProbe.Path = "/readyz"
			if test == "assignment-change" {
				f.readStatus = func(read int, status *ioriv1.RevisionStatus) {
					if read == 3 {
						status.CurrentAssignmentGeneration = proto.Int64(status.GetCurrentAssignmentGeneration() + 1)
					}
				}
			}
			args := []string{"check", "--env", "env/" + f.view.Environment.Id, "--component", "app"}
			if test == "with-marker" {
				args = append(args, "--expect-marker", "demo")
			}
			options, ok := parseAdminWeb(append(args, "--note-ref", saved.reference()))
			if !ok || options.envID != f.view.Environment.Id {
				t.Fatal("typed environment or note reference rejected")
			}
			var reads atomic.Int32
			tr := adminWebTestTransport(t, adminWebHost, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unexpected write or credential")
					w.WriteHeader(400)
					return
				}
				if r.RequestURI == "/readyz" {
					fmt.Fprint(w, `{"status":"ready","marker":"demo"}`)
					return
				}
				if r.RequestURI != "/notes/"+saved.ID {
					t.Error("unexpected path")
					w.WriteHeader(400)
					return
				}
				reads.Add(1)
				note := saved
				switch test {
				case "changed-id":
					note.ID = "ABCDEFGHIJKLMNOPQRSTUVWXY2"
				case "changed-content":
					note.Text += " changed"
				case "missing":
					w.WriteHeader(404)
					return
				case "redirect":
					http.Redirect(w, r, "https://external.invalid/", 307)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]adminWebNote{"note": note})
			}, false)
			result, err := checkAdminWeb(t.Context(), f, tr, options)
			if reads.Load() != 1 {
				t.Fatal("saved note must be fetched exactly once")
			}
			if test == "ok" || test == "with-marker" {
				if err != nil || result.NoteID != saved.ID || result.NoteRef != saved.reference() || result.MarkerMatched != (test == "with-marker") || f.reads != 3 {
					t.Fatalf("unexpected result %+v %v", result, err)
				}
			} else if err == nil || result != (adminWebResult{}) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("expected a safe refusal, got %+v %v", result, err)
			}
		})
	}
	for _, tail := range [][]string{
		{"--note-ref", saved.reference()},
		{"--component", "app", "--note-ref", saved.reference(), "--notes-token-file", "name"},
		{"--component", "app", "--note-ref", saved.reference(), "--note-ref", saved.reference()},
		{"--component", "app", "--note-ref", saved.ID},
		{"--component", "app", "--note-ref", "../../" + saved.reference()},
		{"--component", "app", "--note-ref", saved.reference() + "?x"},
	} {
		if _, ok := parseAdminWeb(append([]string{"check", "--env", "env/ien-0123456789abcdefg"}, tail...)); ok {
			t.Fatalf("accepted invalid options %v", tail)
		}
	}
}

func adminWebTestTransport(t *testing.T, host string, handler http.HandlerFunc, extraSANOnWrite bool) *http.Transport {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	pair := closeCertificate(t, template, template, nil)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	tr, err := ioriclient.NewSingleExchangeTransport("")
	if err != nil {
		t.Fatal(err)
	}
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	tr.TLSClientConfig.RootCAs.AddCert(pair.Leaf)
	if extraSANOnWrite {
		additional := *template
		additional.SerialNumber = big.NewInt(3)
		additional.DNSNames = []string{host, "other.invalid"}
		bad := closeCertificate(t, &additional, &additional, nil)
		tr.TLSClientConfig.RootCAs.AddCert(bad.Leaf)
		var handshakes atomic.Int32
		srv.TLS.Certificates = nil
		srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if handshakes.Add(1) > 1 {
				return &bad, nil
			}
			return &pair, nil
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Cleanup(tr.CloseIdleConnections)
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != host+":443" {
			t.Error("unexpected dial target")
			return nil, errors.New("unexpected dial target")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return tr
}

func TestAdminWebNotesTokenFileIsPrivateAndSessionLocal(t *testing.T) {
	workspace := protectedTestDirectory(t)
	for _, test := range []struct {
		file string
		body string
		mode os.FileMode
		ok   bool
	}{
		{"valid", "example-token\r\n", 0600, true},
		{"lines", "example-token\nAuthorization:", 0600, false},
		{"public", "example-token", 0644, false},
		{"long", strings.Repeat("a", 257), 0600, false},
	} {
		path := filepath.Join(workspace, test.file)
		if err := os.WriteFile(path, []byte(test.body), 0600); err != nil {
			t.Fatal(err)
		}
		// Set the exact fixture permissions even when the runner uses umask 077.
		if err := os.Chmod(path, test.mode); err != nil {
			t.Fatal(err)
		}
		token, err := readAdminWebNoteToken(workspace, test.file)
		if test.ok != (err == nil) || test.ok && string(token) != "example-token" {
			t.Fatalf("file %s: valid=%t", test.file, err == nil)
		}
		clear(token)
	}
	if err := os.Symlink("valid", filepath.Join(workspace, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"linked", "../valid", filepath.Join(workspace, "valid"), "iori"} {
		if _, err := readAdminWebNoteToken(workspace, path); err == nil {
			t.Fatalf("accepted unsafe token source %s", path)
		}
	}
}

func TestAdminTunnelPassesWebTrustOnly(t *testing.T) {
	t.Setenv("IORI_ADMIN_ROUTE_CA_FILE", "/etc/iori-admin/managed-https-root.crt")
	t.Setenv("IORI_ADMIN_INSTALLATION_ID", "iori-mvp")
	t.Setenv("IORI_ADMIN_ROUTE_KEY_FILE", "forbidden")
	t.Setenv("HTTPS_PROXY", "forbidden")
	env := adminTunnelEnvironment(t.TempDir())
	if !slices.Contains(env, "IORI_ADMIN_ROUTE_CA_FILE=/etc/iori-admin/managed-https-root.crt") ||
		!slices.Contains(env, "IORI_ADMIN_INSTALLATION_ID=iori-mvp") || strings.Contains(strings.Join(env, "\n"), "forbidden") {
		t.Fatal("tunnel trust projection")
	}
}
