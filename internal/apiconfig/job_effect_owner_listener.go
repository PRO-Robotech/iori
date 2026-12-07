// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	jobAdmissionPath    = "/v1/admission"
	jobAdmissionTimeout = 5 * time.Second
)

type jobOwnerListener struct {
	Address         string `json:"address"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	ClientCAFile    string `json:"clientCAFile"`
	PeerURI         string `json:"peerUri"`
}

func jobListener(profile ControllerListener, peerURI string) jobOwnerListener {
	return jobOwnerListener{Address: profile.Address, CertificateFile: profile.CertificateFile,
		KeyFile: profile.KeyFile, ClientCAFile: profile.ClientCAFile, PeerURI: peerURI}
}

func (cfg jobOwnerListener) open(name string, timeout time.Duration, additionalPeers ...string) (*http.Server, error) {
	if !ownerhttp.ValidPeerURI(cfg.PeerURI) {
		return nil, fmt.Errorf("%s requires an exact SPIFFE peer URI", name)
	}
	server, err := ownerListener(ControllerListener{Address: cfg.Address, CertificateFile: cfg.CertificateFile,
		KeyFile: cfg.KeyFile, ClientCAFile: cfg.ClientCAFile}, name, timeout)
	if err != nil {
		return nil, err
	}
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && len(state.PeerCertificates) != 0 {
			leaf := state.PeerCertificates[0]
			if ownerhttp.MatchesPeerURI(leaf, cfg.PeerURI) {
				return nil
			}
			for _, peer := range additionalPeers {
				if ownerhttp.MatchesPeerURI(leaf, peer) {
					return nil
				}
			}
		}
		return fmt.Errorf("%s peer certificate does not match its installed SPIFFE URI", name)
	}
	server.ReadHeaderTimeout = min(timeout, 2*time.Second)
	server.ReadTimeout = min(timeout, 5*time.Second)
	server.WriteTimeout = server.ReadTimeout + timeout
	server.IdleTimeout = 15 * time.Second
	return server, nil
}

func jobWebhook(peerURI string, admission http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.EscapedPath() != jobAdmissionPath || r.URL.Opaque != "" || r.URL.ForceQuery ||
			!validJobAdmissionQuery(r.URL.RawQuery) {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], peerURI) {
			http.Error(w, "kube-apiserver peer required", http.StatusForbidden)
			return
		}
		admission.ServeHTTP(w, r)
	})
}

func validJobAdmissionQuery(rawQuery string) bool {
	if rawQuery == "" {
		return true
	}
	// kube-apiserver sends its request deadline as a whole-second timeout.
	value, ok := strings.CutPrefix(rawQuery, "timeout=")
	if !ok {
		return false
	}
	timeout, err := time.ParseDuration(value)
	return err == nil && timeout >= time.Second && timeout <= 30*time.Second &&
		timeout%time.Second == 0 && timeout.String() == value
}
