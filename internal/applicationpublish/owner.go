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
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	PermitLifetime     = 4 * time.Second
	KindInstallationID = "iori-mvp"
	AuthorityDNS       = "iori-api.prt-iori.svc.cluster.local"
	AuthorityPath      = "/internal/v1/application-image-claims"
	AuthorityURI       = "spiffe://iori-kind.local/owners/iori-api"
	PublisherClientURI = "spiffe://iori-kind.local/owners/application-publication-client"
	AuthorityAddress   = ":18443"
	operationCreate    = "create"
	operationCleanup   = "cleanup"
	maxClaimReply      = 16 << 10
)

var publisherUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Claim is the publisher's view of the WAL-confirmed import. Session revocation
// identifiers and the invoking user's credential stay with the Iori API.
type Claim struct {
	Order
	Installation string    `json:"installationId"`
	ProjectID    string    `json:"projectId"`
	ID           string    `json:"claimId"`
	Until        time.Time `json:"claimUntil"`
	State        string    `json:"state"`
	PermitID     string    `json:"permitId"`
	AccountUID   string    `json:"accountUid,omitempty"`
	JobUID       string    `json:"jobUid,omitempty"`
}

func (c Claim) ImageAndDigest(registry string) (string, string, bool) {
	image, valid := c.Order.Image(registry)
	_, digest, _ := strings.Cut(image, "@")
	return image, digest, valid
}

func (c Claim) valid(registry, installation string, now time.Time) bool {
	_, _, valid := c.ImageAndDigest(registry)
	if !valid || c.Installation != installation || !ids.IsValid(c.ProjectID, "prj") ||
		len(c.ID) == 0 || len(c.ID) > 64 || !ids.IsValid(c.PermitID, "req") ||
		!now.Before(c.Until) || c.Until.After(now.Add(24*time.Second)) {
		return false
	}
	switch c.State {
	case "pending":
		return c.AccountUID == "" && c.JobUID == ""
	case "running", "published", "failed":
		return publisherUID.MatchString(c.AccountUID) && publisherUID.MatchString(c.JobUID)
	default:
		return false
	}
}

type Progress struct {
	State      string `json:"state"`
	AccountUID string `json:"accountUid,omitempty"`
	JobUID     string `json:"jobUid,omitempty"`
}

func (p Progress) matches(item Claim) bool {
	switch p.State {
	case "running", "published", "failed":
		return (item.State == "pending" || item.State == "running") &&
			publisherUID.MatchString(p.AccountUID) && publisherUID.MatchString(p.JobUID) &&
			(item.JobUID == "" || item.JobUID == p.JobUID && item.AccountUID == p.AccountUID)
	case "retry":
		return p.AccountUID == "" && p.JobUID == ""
	case "parked":
		return item.State == "pending" && p.AccountUID == "" && p.JobUID == ""
	case "cleaned":
		return (item.State == "published" || item.State == "failed") && p.AccountUID == "" && p.JobUID == ""
	default:
		return false
	}
}

type queueRequest struct {
	Operation string    `json:"operation"`
	Claim     *Claim    `json:"claim,omitempty"`
	Progress  *Progress `json:"progress,omitempty"`
}

type claimBatch struct {
	Claims []Claim `json:"claims"`
}

type permitReply struct {
	Until time.Time `json:"until"`
}

func NewAuthorityServer(load func() (tls.Certificate, error), clients *x509.CertPool, authority *Authority) (*http.Server, error) {
	if authority == nil || clients == nil || clients.Equal(x509.NewCertPool()) || load == nil {
		return nil, errors.New("invalid image import authority server identity")
	}
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		leaf, err := load()
		now := time.Now()
		if err != nil || !ownerhttp.MatchesPeerURI(leaf.Leaf, AuthorityURI) ||
			leaf.Leaf.VerifyHostname(AuthorityDNS) != nil || leaf.PrivateKey == nil ||
			len(leaf.Certificate) == 0 || now.Before(leaf.Leaf.NotBefore) || !now.Before(leaf.Leaf.NotAfter) {
			return nil, errors.New("invalid image import authority TLS certificate")
		}
		return &leaf, nil
	}
	initial, err := certificate(nil)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr: AuthorityAddress, Handler: authority.handler(),
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 7 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{*initial}, GetCertificate: certificate, MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients.Clone(),
			SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(s tls.ConnectionState) error {
				if s.ServerName != AuthorityDNS || !publisherAuthenticated(&s) {
					return errors.New("unauthorized image publisher client")
				}
				return nil
			},
		},
	}, nil
}

func publisherAuthenticated(state *tls.ConnectionState) bool {
	return state != nil && len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 &&
		ownerhttp.MatchesPeerURI(state.PeerCertificates[0], PublisherClientURI)
}

func (a *Authority) handler() http.Handler {
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !publisherAuthenticated(r.TLS) || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.RequestURI() != AuthorityPath || r.URL.IsAbs() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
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
		var req queueRequest
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || !Decode(raw, &req) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var response any
		switch {
		case req.Operation == "claim" && req.Claim == nil && req.Progress == nil:
			response, err = a.claim(ctx)
		case req.Claim == nil || !req.Claim.valid(a.registry, a.installation, time.Now()):
			w.WriteHeader(http.StatusBadRequest)
			return
		case (req.Operation == operationCreate || req.Operation == operationCleanup) && req.Progress == nil:
			response, err = a.permit(ctx, *req.Claim, req.Operation)
		case req.Operation == "finish" && req.Progress != nil && req.Progress.matches(*req.Claim):
			err = a.finish(ctx, *req.Claim, *req.Progress)
			response = struct{}{}
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if errors.Is(err, store.ErrImageImportClaimLost) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if err != nil || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})
}
