// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	AssignmentAPIOrigin    = "https://" + applicationpublish.AuthorityDNS + applicationpublish.AuthorityAddress
	AssignmentAPIServerURI = applicationpublish.AuthorityURI
	AssignmentIssuerURI    = "spiffe://iori-kind.local/owners/iori-managed-https-issuer"
	AssignmentPullPath     = "/v1/managed-https/assignments/pull"
	AssignmentRecheckPath  = "/v1/managed-https/assignments/recheck"
	AssignmentReportPath   = "/v1/managed-https/assignments/report"

	assignmentRequestLimit  = 2 << 10
	assignmentResponseLimit = 16 << 10
	assignmentTimeout       = 5 * time.Second
)

type assignmentBatch struct {
	Intents []AssignmentIntent `json:"intents"`
}

// IsAssignmentPeer can also be used in the private Iori listener's TLS
// VerifyConnection callback, before the handshake is marked complete.
func IsAssignmentPeer(state *tls.ConnectionState) bool {
	return state != nil && state.Version == tls.VersionTLS13 && state.ServerName == applicationpublish.AuthorityDNS &&
		len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 &&
		validAssignmentClientLeaf(state.PeerCertificates[0], time.Now())
}

func validAssignmentClientLeaf(leaf *x509.Certificate, now time.Time) bool {
	return ownerhttp.MatchesPeerURI(leaf, AssignmentIssuerURI) &&
		len(leaf.ExtKeyUsage) == 1 && leaf.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth &&
		len(leaf.DNSNames) == 0 && len(leaf.EmailAddresses) == 0 && len(leaf.IPAddresses) == 0 &&
		!now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// NewAssignmentHandler serves the central assignment API on a listener with
// TLS 1.3 and RequireAndVerifyClientCert. Each request also checks the exact
// issuer identity and a still-valid verified chain.
func NewAssignmentHandler(api AssignmentAPI, installationID, clusterID string) (http.Handler, error) {
	if api == nil || !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) {
		return nil, ErrInvalidAssignment
	}
	slots := make(chan struct{}, AssignmentBatchLimit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		authenticated := func() bool {
			return IsAssignmentPeer(r.TLS) && ownerhttp.PeerValidAt(*r.TLS, time.Now())
		}
		if !authenticated() || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		path := r.URL.Path
		if r.Method != http.MethodPost || r.RequestURI != path || r.URL.String() != path ||
			(path != AssignmentPullPath && path != AssignmentRecheckPath && path != AssignmentReportPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
			len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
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
		raw, err := io.ReadAll(io.LimitReader(r.Body, assignmentRequestLimit+1))
		if err != nil || len(raw) > assignmentRequestLimit {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), assignmentTimeout)
		defer cancel()
		if !authenticated() || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		var reply any
		switch path {
		case AssignmentPullPath:
			if !jwsv1.DecodeCanonical(raw, &struct{}{}) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			intents, readErr := api.Pull(ctx)
			if readErr != nil || ValidateAssignmentBatch(installationID, clusterID, intents) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			reply = assignmentBatch{Intents: intents}
		case AssignmentRecheckPath:
			var ref AssignmentRef
			if !jwsv1.DecodeCanonical(raw, &ref) || ref.Validate() != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			permit, readErr := api.Recheck(ctx, ref)
			if readErr != nil || permit.Validate(ref, time.Now()) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			reply = permit
		case AssignmentReportPath:
			var result AssignmentResult
			if !jwsv1.DecodeCanonical(raw, &result) || result.Validate() != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := api.Report(ctx, result); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			reply = struct{}{}
		}
		out, err := encodeAssignment(reply)
		if err != nil || len(out) > assignmentResponseLimit || ctx.Err() != nil || !authenticated() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}), nil
}

// AssignmentClient reads and reports work directly at the installed Iori
// authority. A fresh connection uses the current projected client-only pair.
type AssignmentClient struct {
	installationID string
	clusterID      string
	roots          *x509.CertPool
	load           func() (tls.Certificate, error)
}

func NewAssignmentClient(installationID, clusterID string, roots *x509.CertPool, load func() (tls.Certificate, error)) (*AssignmentClient, error) {
	if !jwsv1.ValidID(installationID) || !jwsv1.ValidID(clusterID) || roots == nil || roots.Equal(x509.NewCertPool()) || load == nil {
		return nil, ErrInvalidAssignment
	}
	c := &AssignmentClient{installationID: installationID, clusterID: clusterID, roots: roots.Clone(), load: load}
	if _, err := c.certificate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *AssignmentClient) certificate() (tls.Certificate, error) {
	cert, err := c.load()
	if err != nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, ErrInvalidAssignment
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || !validAssignmentClientLeaf(leaf, time.Now()) {
		return tls.Certificate{}, ErrInvalidAssignment
	}
	cert.Leaf = leaf
	return cert, nil
}

func (c *AssignmentClient) Pull(ctx context.Context) ([]AssignmentIntent, error) {
	var batch assignmentBatch
	if err := c.call(ctx, AssignmentPullPath, struct{}{}, &batch); err != nil {
		return nil, err
	}
	if err := ValidateAssignmentBatch(c.installationID, c.clusterID, batch.Intents); err != nil {
		return nil, err
	}
	return batch.Intents, nil
}

func (c *AssignmentClient) Recheck(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
	var permit AssignmentPermit
	if err := ref.Validate(); err != nil {
		return permit, err
	}
	if err := c.call(ctx, AssignmentRecheckPath, ref, &permit); err != nil {
		return AssignmentPermit{}, err
	}
	if err := permit.Validate(ref, time.Now()); err != nil {
		return AssignmentPermit{}, err
	}
	return permit, nil
}

func (c *AssignmentClient) Report(ctx context.Context, result AssignmentResult) error {
	if err := result.Validate(); err != nil {
		return err
	}
	return c.call(ctx, AssignmentReportPath, result, &struct{}{})
}

func (c *AssignmentClient) call(ctx context.Context, path string, request, reply any) error {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalidAssignment
	}
	cert, err := c.certificate()
	if err != nil {
		return err
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: AssignmentAPIOrigin, Path: path, PeerURI: AssignmentAPIServerURI, RootCAs: c.roots,
		ClientCertificate: cert, Timeout: assignmentTimeout + time.Second, MinTLSVersion: tls.VersionTLS13,
		RequestLimit: assignmentRequestLimit, ResponseLimit: assignmentResponseLimit, CancelDialWithRequest: true,
	})
	if err != nil {
		return err
	}
	raw, err := encodeAssignment(request)
	if err != nil {
		return err
	}
	response, err := client.Post(ctx, raw)
	if err != nil {
		return err
	}
	if !jwsv1.DecodeCanonical(response, reply) {
		return ErrInvalidAssignment
	}
	return ctx.Err()
}
