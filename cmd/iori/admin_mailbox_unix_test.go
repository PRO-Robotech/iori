//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testMailboxMessageID = "2FBBJL7M7OKnpVWZgh2ped"
	testMailboxLetter    = "Подтвердите адрес почты, чтобы продолжить работу.\r\n\r\nКод подтверждения:\r\n\r\n    " +
		registerTestCode + "\r\n\r\nКод применяется один раз.\r\n"
)

func TestAdminTestMailboxRegistrationUsesItsOwnAddressAndOnlyReadsPassword(t *testing.T) {
	var previousAddress string
	for _, verified := range []bool{true, false} {
		var registeredAddress atomic.Value
		var kanameRequests, mailboxRequests atomic.Int32
		kaname := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			step := kanameRequests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.String() {
			case "/iam/v1/auth/csrf?form=register":
				if step != 1 || r.Method != http.MethodGet || mailboxRequests.Load() != 0 {
					t.Error("unexpected registration CSRF request")
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": registerTestCSRF})
			case "/iam/v1/auth/register":
				var form map[string]string
				if step != 2 || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&form) != nil ||
					form["password"] != registerTestPassword || form["csrfToken"] != registerTestCSRF ||
					!adminTestMailboxAddress.MatchString(form["email"]) {
					t.Error("invalid synthetic registration form")
				}
				registeredAddress.Store(form["email"])
				setAdminRegistrationTestCookie(w, "kaname_session", registerTestSession)
				_, _ = io.WriteString(w, `{"session":{"emailVerified":false}}`)
			case "/iam/v1/auth/csrf?form=verify-email-confirm":
				if step != 3 || r.Method != http.MethodGet || mailboxRequests.Load() != 2 ||
					adminRegistrationTestCookie(r, "kaname_session") != registerTestSession {
					t.Error("verification did not follow delivery in the original Kaname session")
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"csrfToken": confirmTestCSRF})
			case "/iam/v1/auth/verify-email/confirm":
				var form map[string]string
				if step != 4 || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&form) != nil ||
					form["code"] != registerTestCode || form["csrfToken"] != confirmTestCSRF ||
					adminRegistrationTestCookie(r, "kaname_session") != registerTestSession {
					t.Error("Kaname did not receive the verification form in the original session")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]bool{"emailVerified": verified}})
			default:
				t.Error("unexpected Kaname request")
			}
		})
		mailpit := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			step := mailboxRequests.Add(1)
			address, _ := registeredAddress.Load().(string)
			if r.Method != http.MethodGet || !adminTestMailboxAddress.MatchString(address) || len(r.Cookies()) != 0 {
				t.Error("mailbox request was not scoped to the new registration")
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/search":
				query := r.URL.Query()
				if step != 1 || len(query) != 2 || query.Get("query") != `to:"`+address+`"` || query.Get("limit") != "5" {
					t.Error("mailbox search did not use the exact recipient")
				}
				writeAdminTestMailboxSearch(w,
					adminTestMailboxFixtureMessage("different", adminTestMailboxSender, registerTestEmail),
					adminTestMailboxFixtureMessage(testMailboxMessageID, adminTestMailboxSender, address),
				)
			case "/api/v1/message/" + testMailboxMessageID:
				if step != 2 || r.URL.RawQuery != "" {
					t.Error("unexpected message request")
				}
				message := adminTestMailboxFixtureMessage(testMailboxMessageID, adminTestMailboxSender, address)
				message["Text"] = testMailboxLetter
				_ = json.NewEncoder(w).Encode(message)
			default:
				t.Error("a different mailbox body was requested")
			}
		})
		setAdminRegistrationTestConfig(t, kaname.URL, kaname.Certificate().Raw)
		client, err := newAdminRegistrationClient(kaname.URL, os.Getenv("IORI_ADMIN_CA_FILE"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.http.CloseIdleConnections)
		mailbox := newAdminTestMailboxFixture(t, mailpit)
		input := io.MultiReader(strings.NewReader(registerTestPassword+"\n"), checkingAdminRegistrationInput{
			reader: strings.NewReader(registerTestLeak),
			check:  func() { t.Error("test mailbox registration read a second line from stdin") },
		})
		var stdout, stderr bytes.Buffer
		exit := runAdminRegistration(t.Context(), client, registerTestEmail, mailbox, input, &stdout, &stderr)
		address, _ := registeredAddress.Load().(string)
		if address != mailbox.address || address == previousAddress || kanameRequests.Load() != 4 || mailboxRequests.Load() != 2 {
			t.Fatal("registration and mailbox did not share a unique server-assigned address")
		}
		previousAddress = address
		if verified {
			if exit != 0 || stdout.String() != "Kaname registration complete. Email verified: "+address+"\n" {
				t.Fatalf("expected confirmed registration and the assigned address, exit %d", exit)
			}
		} else if exit != 10 || stdout.Len() != 0 {
			t.Fatalf("unconfirmed registration printed success or returned the wrong exit status, exit %d", exit)
		}
		if strings.Contains(stderr.String(), address) || strings.Contains(stderr.String(), "code from the Kaname email") {
			t.Error("test mailbox registration exposed the address in diagnostics or requested manual verification")
		}
		assertAdminRegistrationSecretsRedacted(t, &stdout, &stderr)
	}
}

func TestAdminTestMailboxRejectsUnrelatedAndMalformedMessages(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		change      func(summary, message map[string]any)
		duplicate   bool
		wantRequest bool
		wantError   bool
	}{
		{name: "wrong sender", change: func(s, _ map[string]any) { s["From"] = map[string]string{"Address": registerTestLeak} }},
		{name: "wrong recipient", change: func(s, _ map[string]any) { s["To"] = []map[string]string{{"Address": registerTestEmail}} }},
		{name: "additional recipient", change: func(s, _ map[string]any) {
			s["To"] = append(s["To"].([]map[string]string), map[string]string{"Address": registerTestEmail})
		}},
		{name: "copy to another recipient", change: func(s, _ map[string]any) { s["Cc"] = []map[string]string{{"Address": registerTestEmail}} }},
		{name: "invalid ID", change: func(s, _ map[string]any) { s["ID"] = "latest" }, wantError: true},
		{name: "ambiguous matches", duplicate: true, wantError: true},
		{name: "different message ID", change: func(_, m map[string]any) { m["ID"] = registerTestLeak }, wantRequest: true, wantError: true},
		{name: "different detail sender", change: func(_, m map[string]any) {
			m["From"] = map[string]string{"Address": registerTestLeak}
		}, wantRequest: true, wantError: true},
		{name: "different detail recipient", change: func(_, m map[string]any) {
			m["To"] = []map[string]string{{"Address": registerTestLeak}}
		}, wantRequest: true, wantError: true},
		{name: "malformed code", change: func(_, m map[string]any) {
			m["Text"] = strings.ReplaceAll(testMailboxLetter, registerTestCode, registerTestLeak)
		}, wantRequest: true, wantError: true},
		{name: "multiple codes", change: func(_, m map[string]any) {
			m["Text"] = testMailboxLetter + "\r\n" + testMailboxLetter
		}, wantRequest: true, wantError: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var bodies atomic.Int32
			var searchedAddress atomic.Value
			server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				searching := r.URL.Path == "/api/v1/search"
				if searching {
					searchedAddress.Store(strings.TrimPrefix(strings.TrimSuffix(r.URL.Query().Get("query"), `"`), `to:"`))
				}
				address, _ := searchedAddress.Load().(string)
				w.Header().Set("Content-Type", "application/json")
				summary := adminTestMailboxFixtureMessage(testMailboxMessageID, adminTestMailboxSender, address)
				message := adminTestMailboxFixtureMessage(testMailboxMessageID, adminTestMailboxSender, address)
				message["Text"] = testMailboxLetter
				if scenario.change != nil {
					scenario.change(summary, message)
				}
				if !searching {
					bodies.Add(1)
					if r.URL.Path != "/api/v1/message/"+testMailboxMessageID {
						t.Error("unexpected message body request")
					}
					_ = json.NewEncoder(w).Encode(message)
					return
				}
				if scenario.duplicate {
					writeAdminTestMailboxSearch(w, summary, summary)
					return
				}
				writeAdminTestMailboxSearch(w, summary)
			})
			mailbox := newAdminTestMailboxFixture(t, server)
			code, err := mailbox.findCode(t.Context())
			wantBodies := int32(0)
			if scenario.wantRequest {
				wantBodies = 1
			}
			if code != nil || (err != nil) != scenario.wantError || bodies.Load() != wantBodies {
				t.Fatal("mailbox failed to enforce the selected message boundary")
			}
			if err != nil && (strings.Contains(err.Error(), registerTestLeak) || strings.Contains(err.Error(), registerTestCode)) {
				t.Fatal("mailbox returned response data in an error")
			}
		})
	}
}

func TestAdminTestMailboxRejectsUnexpectedResponsesAndUntrustedHTTPS(t *testing.T) {
	var requests atomic.Int32
	server := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/api/v1/search" {
			t.Error("mailbox followed a redirect")
		}
		w.Header().Set("Location", "/"+registerTestLeak)
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, registerTestLeak)
	})
	mailbox := newAdminTestMailboxFixture(t, server)
	transport := mailbox.http.Transport.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("mailbox HTTPS transport can use a proxy")
	}
	if _, err := mailbox.findCode(t.Context()); !errors.Is(err, errAdminTestMailboxReply) || requests.Load() != 1 {
		t.Fatal("mailbox did not reject the redirect")
	}
	mailbox.address = registerTestEmail
	if _, err := mailbox.findCode(t.Context()); err == nil || requests.Load() != 1 {
		t.Fatal("mailbox searched for an address it did not assign")
	}
	transport.CloseIdleConnections()
	mailbox.address = newAdminTestMailboxAddress()
	untrusted := newAdminTestMailboxFixture(t, server)
	untrusted.http.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
	if _, err := untrusted.findCode(t.Context()); err == nil || requests.Load() != 1 {
		t.Fatal("mailbox requested data from an untrusted HTTPS endpoint")
	}
	wrongHostname := newAdminTestMailboxFixture(t, server)
	wrongHostname.origin = "https://wrong-mailbox.example.test"
	wrongHostname.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	if _, err := wrongHostname.findCode(t.Context()); err == nil || requests.Load() != 1 {
		t.Fatal("mailbox accepted a different TLS hostname")
	}
	for _, response := range []struct{ media, body string }{
		{"application/json", registerTestLeak},
		{"application/json", strings.Repeat(" ", adminTestMailboxReplyLimit+1)},
		{"application/json", `{"messages": [null], "messages_count": 0}`},
		{"text/html", `{"messages": [], "messages_count": 0}`},
	} {
		bad := newAdminRegistrationTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", response.media)
			_, _ = io.WriteString(w, response.body)
		})
		if code, err := newAdminTestMailboxFixture(t, bad).findCode(t.Context()); code != nil || !errors.Is(err, errAdminTestMailboxReply) {
			t.Fatal("mailbox accepted a malformed response")
		}
	}
}

func TestAdminTestMailboxReadsProjectedCA(t *testing.T) {
	mount := t.TempDir()
	if err := os.Mkdir(filepath.Join(mount, "revision"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("revision", filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Base(adminTestMailboxCAFile)
	if err := os.WriteFile(filepath.Join(mount, "revision", file), []byte("public CA fixture"), 0444); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mount, file)
	if err := os.Symlink(filepath.Join("..data", file), path); err != nil {
		t.Fatal(err)
	}
	if ca, err := readAdminTestMailboxCA(path); err != nil || string(ca) != "public CA fixture" {
		t.Fatal("could not read a ConfigMap-projected CA")
	}
	if _, err := readAdminTestMailboxCA(mount); err == nil {
		t.Fatal("directory was accepted as the mailbox CA")
	}
}

func newAdminTestMailboxFixture(t *testing.T, server *httptest.Server) *adminTestMailbox {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	mailbox, err := newAdminTestMailbox(server.URL, ca)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mailbox.http.CloseIdleConnections)
	return mailbox
}

func adminTestMailboxFixtureMessage(id, from, to string) map[string]any {
	return map[string]any{
		"ID": id, "From": map[string]string{"Address": from}, "To": []map[string]string{{"Address": to}},
	}
}

func writeAdminTestMailboxSearch(w http.ResponseWriter, messages ...map[string]any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"messages": messages, "messages_count": len(messages)})
}
