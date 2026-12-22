// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

// ACLFederation names the independently enrolled service account for the
// reconciler. Assignment subjects and workload permissions are kept separate.
type ACLFederation struct {
	AccountID        string `json:"accountId"`
	ClientID         string `json:"clientId"`
	ServiceAccountID string `json:"serviceAccountId"`
	Audience         string `json:"audience"`
}

type aclAdmission struct {
	binding         ACLFederation
	authenticate    func(context.Context, string) (access.Actor, error)
	reader, control http.Handler
}

func (h aclAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path := r.URL.EscapedPath()
	if r.Method != http.MethodPost || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 0 ||
		"https://"+r.Host != vaultprojection.ACLOrigin || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() ||
		(!vaultprojection.ControlPath(path) && !vaultgrant.FederatedProjectionPath(path)) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	for _, key := range []string{"Proxy-Authorization", "X-Vault-Token", "Cookie", "Impersonate-User", "X-Forwarded-Client-Cert"} {
		if len(r.Header.Values(key)) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" || strings.ContainsAny(token, " \t\r\n,") || len(r.Header.Values("Authorization")) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	actor, err := h.authenticate(ctx, token)
	if err != nil {
		if errors.Is(err, access.ErrUnavailable) {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusUnauthorized)
		}
		return
	}
	if ctx.Err() != nil || actor.AccountID != h.binding.AccountID || actor.ClientID != h.binding.ClientID ||
		actor.SubjectID != "service_account:"+h.binding.ServiceAccountID || actor.DirectAudience != vaultprojection.ACLOrigin ||
		!actor.ExpiresAt.After(time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, stop := context.WithDeadline(ctx, actor.ExpiresAt)
	defer stop()
	req := r.Clone(ctx)
	req.Header.Del("Authorization")
	if vaultprojection.ControlPath(path) {
		h.control.ServeHTTP(w, req)
		return
	}
	h.reader.ServeHTTP(w, req)
}

func (c Config) openACLController(ctx context.Context, wal store.WALAuthority) (*http.Server, func() error, error) {
	cfg := c.VaultProjectionAuthority
	binding := *cfg.ACL
	native := cfg.NativeWorkloads
	if binding.AccountID == "" || binding.ClientID == "" || binding.ServiceAccountID == "" || binding.Audience != vaultprojection.ACLOrigin ||
		binding.Audience == c.PublicKaname.Audience || binding.Audience == c.PrivateKaname.Audience ||
		native == nil || native.Fence == nil || cfg.aclReader == nil || cfg.Listener.TLSConfig == nil ||
		len(cfg.Listener.TLSConfig.Certificates) != 1 || c.Database == nil || c.Database.ConnConfig == nil {
		return nil, nil, errors.New("incomplete ACL federation or projection authority")
	}
	for key, subject := range c.PrivateKaname.ServiceAccountClients {
		if key == binding.ClientID || subject == binding.ServiceAccountID {
			return nil, nil, errors.New("ACL and assignment federation must be independent")
		}
	}
	auth := c.PrivateKaname
	auth.Audience, auth.ExcludedAudience, auth.RequireDirectAudience = binding.Audience, c.PrivateKaname.Audience, true
	auth.PortalClientID, auth.VaultExchange = "", nil
	auth.ServiceAccountClients = map[string]string{binding.ClientID: binding.ServiceAccountID}
	kaname, err := access.NewKaname(auth)
	if err != nil {
		return nil, nil, err
	}
	db := c.Database.Copy()
	db.ConnConfig.User = "iori_vault_projection_reconcile"
	db.MaxConns = 3
	db.MinConns = 0
	db.MinIdleConns = 0
	journal, err := vaultprojection.OpenPostgresJournal(ctx, db, wal)
	if err != nil {
		_ = kaname.Close()
		return nil, nil, err
	}
	control := vaultprojection.Control{InstallationID: c.Vault.InstallationID, ProfileDigest: c.Vault.ProfileDigest,
		TargetID: native.Installation.TargetID, Journal: journal, Fence: native.Fence}
	handler := aclAdmission{binding: binding, authenticate: kaname.Authenticate, reader: cfg.aclReader, control: http.HandlerFunc(control.ServeAuthorized)}
	return &http.Server{Addr: ":11444", Handler: handler,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: cfg.Listener.TLSConfig.Certificates},
			ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 6 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10},
		func() error { journal.Close(); return kaname.Close() }, nil
}
