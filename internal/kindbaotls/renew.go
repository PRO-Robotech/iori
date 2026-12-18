// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindbaotls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	renewAddress = ":8215"
	loginPath    = "/v1/auth/k8s-kind/login"
	signPath     = "/v1/pki-openbao-server/sign/openbao-server"
	renewRole    = "bao-openbao-server"
)

// Maintain stages working certificates for OpenBao's native TLS reload and
// exposes the limited cert-manager renewal path using independent TLS.
func Maintain(ctx context.Context, diagnostics io.Writer) error {
	server := &http.Server{
		Addr:              renewAddress,
		Handler:           renewalHandler(renewalTransport{caFile: filepath.Join(bootstrapDirectory, "ca.crt")}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				pair, err := tls.LoadX509KeyPair(filepath.Join(bootstrapDirectory, "tls.crt"), filepath.Join(bootstrapDirectory, "tls.key"))
				return &pair, err
			},
		},
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go refreshLoop(ctx, diagnostics)
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	if err := server.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return errors.New("OpenBao certificate renewal listener failed")
	}
	return nil
}

type renewalTransport struct {
	caFile string
}

func (t renewalTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	roots, err := renewalCAPool(t.caFile)
	if err != nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, err
	}
	// Each request must authenticate against the current projection, including
	// when the upstream keeps a previously authenticated connection open.
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: kindidentity.OpenBaoServerName},
		DisableKeepAlives: true,
	}
	return transport.RoundTrip(request)
}

func renewalCAPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("OpenBao bootstrap CA is unavailable")
	}
	invalid := errors.New("OpenBao bootstrap TLS projection has an invalid CA bundle")
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, invalid
	}
	pool := x509.NewCertPool()
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		// pem.Decode can skip invalid data before a valid certificate.
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, invalid
		}
		pool.AddCert(cert)
		data = bytes.TrimSpace(rest)
	}
	return pool, nil
}

func refreshLoop(ctx context.Context, diagnostics io.Writer) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	last := ""
	for {
		err := refreshServing(issuedDirectory, trustDirectory, activeBundle, time.Now())
		message := ""
		if err != nil {
			message = err.Error()
			if message != last {
				fmt.Fprintln(diagnostics, message)
			}
		}
		last = message
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type renewalLogin struct {
	Role string `json:"role"`
	JWT  string `json:"jwt"`
}

func renewalHandler(upstream http.RoundTripper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		path := r.URL.Path
		if !(r.Method == http.MethodGet && path == healthPath || r.Method == http.MethodPost && (path == loginPath || path == signPath)) {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		defer clear(body)
		if err != nil {
			http.Error(w, "invalid certificate renewal request", http.StatusBadRequest)
			return
		}
		if path == loginPath {
			var login renewalLogin
			if json.Unmarshal(body, &login) != nil || login.Role != renewRole || login.JWT == "" {
				http.Error(w, "invalid certificate renewal role", http.StatusForbidden)
				return
			}
			// Rebuild the body so only the accepted role and JWT reach OpenBao.
			authorized, _ := json.Marshal(login)
			defer clear(authorized)
			body = authorized
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, r.Method, kindidentity.OpenBaoBootstrapOrigin+path, bytes.NewReader(body))
		if err != nil {
			http.Error(w, "invalid certificate renewal route", http.StatusBadRequest)
			return
		}
		request.Header.Set("Content-Type", "application/json")
		if path == signPath {
			request.Header.Set("X-Vault-Token", r.Header.Get("X-Vault-Token"))
		}
		response, err := upstream.RoundTrip(request)
		if err != nil {
			http.Error(w, "OpenBao certificate renewal is unavailable", http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	})
}
