// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type Reconciler interface {
	Reconcile(context.Context, ReconcileRequest) (Result, error)
}

const (
	PermitLifetime     = 4 * time.Second
	KindInstallationID = "iori-mvp"
)

// ReconcileRequest identifies one persisted order. A zero permit is a status
// read and grants no authorization to create Kubernetes objects.
type ReconcileRequest struct {
	Order
	Installation string    `json:"installationId"`
	PermitUntil  time.Time `json:"permitUntil"`
}

func (r ReconcileRequest) AllowsWrite(now time.Time) bool {
	return now.Before(r.PermitUntil) && !r.PermitUntil.After(now.Add(PermitLifetime))
}

func Server(registry, installation string, load func() (tls.Certificate, error), clients *x509.CertPool, controller Reconciler) (*http.Server, error) {
	if !ValidRegistry(registry) || installation == "" || controller == nil || clients == nil || clients.Equal(x509.NewCertPool()) || load == nil {
		return nil, errors.New("invalid image publisher server identity or registry")
	}
	// Projected cert-manager volumes can rotate while a Deployment is running.
	// Use a new, validated pair on every connection and never serve a stale leaf.
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		leaf, err := load()
		now := time.Now()
		if err != nil || !ownerhttp.MatchesPeerURI(leaf.Leaf, OwnerURI) ||
			leaf.Leaf.VerifyHostname("application-publisher.prt-oci-publish.svc.cluster.local") != nil ||
			leaf.PrivateKey == nil || len(leaf.Certificate) == 0 || now.Before(leaf.Leaf.NotBefore) || !now.Before(leaf.Leaf.NotAfter) {
			return nil, errors.New("invalid image publisher TLS certificate")
		}
		return &leaf, nil
	}
	if _, err := certificate(nil); err != nil {
		return nil, err
	}
	return &http.Server{
		Addr: ":9443", Handler: ownerHandler(registry, installation, controller),
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 6 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{
			GetCertificate: certificate, MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients.Clone(),
			SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(s tls.ConnectionState) error {
				if !clientAuthenticated(&s) {
					return errors.New("unauthorized image publication client")
				}
				return nil
			},
		},
	}, nil
}

func clientAuthenticated(state *tls.ConnectionState) bool {
	return state != nil && len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 &&
		ownerhttp.MatchesPeerURI(state.PeerCertificates[0], ClientURI)
}

func ownerHandler(registry, installation string, controller Reconciler) http.Handler {
	slots := make(chan struct{}, 8)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !clientAuthenticated(r.TLS) || len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.RequestURI() != OwnerPath || r.URL.IsAbs() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) > 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		var order ReconcileRequest
		data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || !Decode(data, &order) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		expected, ok := order.Image(registry)
		if !ok || order.Installation != installation {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !order.PermitUntil.IsZero() && !order.AllowsWrite(time.Now()) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		result, err := controller.Reconcile(ctx, order)
		if err != nil || ctx.Err() != nil || !result.valid(expected) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
}

func (result Result) valid(expected string) bool {
	return (result.State == "published" && result.Image == expected && expected != "") ||
		(result.Image == "" && (result.State == "pending" || result.State == "failed" || result.State == "missing"))
}
