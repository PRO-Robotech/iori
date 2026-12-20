// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type QueueClient struct {
	registry string
	roots    *x509.CertPool
	load     func() (tls.Certificate, error)
}

func NewQueueClient(registry string, roots *x509.CertPool, load func() (tls.Certificate, error)) (*QueueClient, error) {
	if !ValidRegistry(registry) || roots == nil || roots.Equal(x509.NewCertPool()) || load == nil {
		return nil, errors.New("invalid application image queue profile")
	}
	client := &QueueClient{registry: registry, roots: roots.Clone(), load: load}
	if _, err := client.credential(); err != nil {
		return nil, err
	}
	return client, nil
}

func (c *QueueClient) credential() (tls.Certificate, error) {
	cert, err := c.load()
	now := time.Now()
	if err != nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 ||
		!ownerhttp.MatchesPeerURI(cert.Leaf, PublisherClientURI) ||
		!slices.Contains(cert.Leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("invalid image publisher client credential")
	}
	return cert, nil
}

func (c *QueueClient) call(ctx context.Context, req queueRequest, response any) error {
	// Each fresh connection checks the projected credential and the exact
	// API server identity. Normal cert-manager key rotation can renew it.
	cert, err := c.credential()
	if err != nil {
		return err
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: "https://" + AuthorityDNS + AuthorityAddress, Path: AuthorityPath,
		PeerURI: AuthorityURI, RootCAs: c.roots, ClientCertificate: cert,
		Timeout: 6 * time.Second, MinTLSVersion: tls.VersionTLS13,
		RequestLimit: maxBody, ResponseLimit: maxClaimReply,
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	raw, err := client.Post(ctx, body)
	if err != nil {
		return err
	}
	if !decode(raw, response, maxClaimReply) {
		return errors.New("invalid image publisher authority response")
	}
	return nil
}

func (c *QueueClient) Claim(ctx context.Context) ([]Claim, error) {
	var batch claimBatch
	if err := c.call(ctx, queueRequest{Operation: "claim"}, &batch); err != nil {
		return nil, err
	}
	if batch.Claims == nil || len(batch.Claims) > 8 {
		return nil, errors.New("invalid image publisher claim batch")
	}
	for _, item := range batch.Claims {
		if !item.valid(c.registry, KindInstallationID, time.Now()) {
			return nil, errors.New("invalid image publisher claim")
		}
	}
	return batch.Claims, nil
}

func (c *QueueClient) CreatePermit(ctx context.Context, item Claim) (time.Time, error) {
	return c.permit(ctx, item, operationCreate)
}

func (c *QueueClient) CleanupPermit(ctx context.Context, item Claim) (time.Time, error) {
	return c.permit(ctx, item, operationCleanup)
}

func (c *QueueClient) permit(ctx context.Context, item Claim, operation string) (time.Time, error) {
	var reply permitReply
	err := c.call(ctx, queueRequest{Operation: operation, Claim: &item}, &reply)
	if err != nil || reply.Until.IsZero() {
		return time.Time{}, err
	}
	now := time.Now()
	if !now.Before(reply.Until) || reply.Until.After(now.Add(PermitLifetime)) || reply.Until.After(item.Until) {
		return time.Time{}, errors.New("invalid image publisher mutation deadline")
	}
	return reply.Until, nil
}

func (c *QueueClient) Finish(ctx context.Context, item Claim, progress Progress) error {
	return c.call(ctx, queueRequest{Operation: "finish", Claim: &item, Progress: &progress}, &struct{}{})
}
