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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type webReaderFixture struct {
	view            *ioriv1.EnvironmentView
	current         *ioriv1.RevisionStatus
	denied, revoked bool
	reads           int
}

func (f *webReaderFixture) GetEnvironment(_ context.Context, id string) (*ioriv1.EnvironmentView, ioriclient.ResponseMeta, error) {
	if f.denied || id != f.view.Environment.Id {
		return nil, ioriclient.ResponseMeta{}, errors.New("denied")
	}
	return f.view, ioriclient.ResponseMeta{}, nil
}

func (f *webReaderFixture) GetRevisionStatus(_ context.Context, id string, revision *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error) {
	f.reads++
	if f.revoked || id != f.view.Environment.Id || revision == nil || *revision != 2 {
		return nil, ioriclient.ResponseMeta{}, errors.New("access changed")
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
		Revision: &revision, DesiredRevision: &desired, State: "ready", Result: "ready"}}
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
			got, err := checkAdminWeb(t.Context(), f, tr, f.view.Environment.Id)
			if test == "live" {
				body, _ := json.Marshal(got)
				if err != nil || f.reads != 1 || string(body) != `{"url":"https://`+adminWebHost+`/ready","revision":"2","httpStatus":200}` {
					t.Fatalf("%s %v", body, err)
				}
			} else if err == nil || got != (adminWebResult{}) || strings.Contains(err.Error(), "private-response") {
				t.Fatalf("misleading or disclosing response %+v %v", got, err)
			}
			if (test == "untrusted" && calls.Load() != 0) || (test != "untrusted" && calls.Load() != 1) {
				t.Fatalf("application requests %d", calls.Load())
			}
		})
	}
}

func TestAdminWebRejectBeforeDial(t *testing.T) {
	for _, test := range []string{"denied", "worker", "manual", "draft", "port", "component", "//other", "/../ready", "/./ready", "/path?token", "/path#fragment", "/%2F", "/\\host", "/\r\n", strings.Repeat("/", 513)} {
		f := webFixture()
		app := f.view.Current.Spec.Components[0]
		switch test {
		case "denied":
			f.denied = true
		case "worker":
			app.Kind = "worker"
		case "manual":
			app.Route = &ioriv1.ExternalRef{Id: "route"}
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
		if _, err := checkAdminWeb(t.Context(), f, nil, f.view.Environment.Id); err == nil || f.reads != 0 {
			t.Fatalf("accepted %q", test)
		}
	}
	var out bytes.Buffer
	if code := runAdminWeb(t.Context(), []string{"check", "--env", "ien-0123456789abcdefg", "--url", "https://other.invalid"}, io.Discard, &out); code != 2 || !strings.Contains(out.String(), adminWebUsage) {
		t.Fatal("unexpected option allowed")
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
