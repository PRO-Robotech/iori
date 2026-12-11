// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	// ErrInvalidWorkloadSnapshot identifies a publication rejected locally.
	ErrInvalidWorkloadSnapshot = errors.New("invalid workload snapshot publication")
	// ErrWorkloadSnapshotUnconfirmed means the publisher did not acknowledge the
	// snapshot. The publisher may already have persisted it.
	ErrWorkloadSnapshotUnconfirmed = errors.New("workload snapshot publication unconfirmed")
)

// WorkloadPublishClientConfig pins the installation and publisher identity.
// The client certificate must be the dedicated observation owner's credential.
type WorkloadPublishClientConfig struct {
	InstallationID    string
	Origin            string
	PeerURI           string
	ClientCertificate tls.Certificate
	RootCAs           *x509.CertPool
	Timeout           time.Duration
	MinTLSVersion     uint16
}

// WorkloadPublishClient sends an immutable observation to the protected
// publisher for a single installation.
type WorkloadPublishClient struct {
	installation string
	owner        *ownerhttp.Client
}

func NewWorkloadPublishClient(config WorkloadPublishClientConfig) (*WorkloadPublishClient, error) {
	if !wireIDPattern.MatchString(config.InstallationID) || config.Timeout <= 0 || config.Timeout > 3*time.Second {
		return nil, ownerhttp.ErrInvalidConfig
	}
	owner, err := ownerhttp.New(ownerhttp.Config{
		Origin: config.Origin, Path: workloadSnapshotPublishPath, PeerURI: config.PeerURI,
		ClientCertificate: config.ClientCertificate, RootCAs: config.RootCAs, Timeout: config.Timeout,
		RequestLimit: maxOwnerBodyBytes, ResponseLimit: 1,
		MinTLSVersion: config.MinTLSVersion,
	})
	if err != nil {
		return nil, err
	}
	return &WorkloadPublishClient{installation: config.InstallationID, owner: owner}, nil
}

// PublishWorkloadSnapshot makes one attempt. If the result is unconfirmed,
// the caller can repeat the same immutable snapshot with its original SnapshotID.
func (c *WorkloadPublishClient) PublishWorkloadSnapshot(ctx context.Context, input WorkloadSnapshot) error {
	if c == nil || c.owner == nil {
		return ErrWorkloadSnapshotUnconfirmed
	}
	if input.InstallationID != c.installation {
		return ErrInvalidWorkloadSnapshot
	}
	snapshot, err := CanonicalWorkloadSnapshot(input)
	if err != nil {
		return ErrInvalidWorkloadSnapshot
	}
	scope, err := newWireScope(snapshot.InstallationID, snapshot.Scope)
	if err != nil {
		return ErrInvalidWorkloadSnapshot
	}
	payload, err := json.Marshal(publishedWorkloadSnapshot{
		Version: 1, Scope: scope, Target: store.FenceTarget{Kind: "workloads", TargetID: snapshot.TargetID},
		ComponentID: snapshot.ComponentID, InstanceIDs: snapshot.InstanceIDs, SnapshotID: snapshot.SnapshotID,
		MeasuredAt: timestamp{snapshot.MeasuredAt}, ValidFrom: timestamp{snapshot.ValidFrom},
		ValidThrough: timestamp{snapshot.ValidThrough}, Data: snapshot.Data,
	})
	if err != nil || len(payload) > maxOwnerBodyBytes {
		return ErrInvalidWorkloadSnapshot
	}
	if err := c.owner.PostNoContent(ctx, payload); err != nil {
		return ErrWorkloadSnapshotUnconfirmed
	}
	return nil
}
