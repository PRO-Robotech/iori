// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	ManifestBirthPath = "/v1/container-create:read"
	maxBirthMessage   = 8 << 10
	birthClockSkew    = 5 * time.Second
)

// ManifestBirthScope identifies one installed runtime lifetime on one node.
// A daemon restart or discontinuity in the CREATE journal requires a new epoch.
type ManifestBirthScope struct {
	InstallationID     string `json:"installationId"`
	ClusterID          string `json:"clusterId"`
	NodeUID            string `json:"nodeUid"`
	RuntimeEpoch       string `json:"runtimeEpoch"`
	RuntimeIncarnation string `json:"runtimeIncarnation"`
}

type ManifestBirthKey struct {
	Scope         ManifestBirthScope `json:"scope"`
	NamespaceUID  UID                `json:"namespaceUid"`
	PodUID        UID                `json:"podUid"`
	SandboxID     string             `json:"sandboxId"`
	ContainerName string             `json:"containerName"`
	ContainerID   string             `json:"containerId"`
	Attempt       uint32             `json:"attempt"`
}

// ManifestBirth is an immutable record made by the trusted CREATE authority
// before Start. The authority captures the actual descriptor chosen at
// creation with exclusive metadata access or an enforced immutable mapping.
type ManifestBirth struct {
	Key                ManifestBirthKey `json:"key"`
	ImageReference     string           `json:"imageReference"`
	ManifestDigest     string           `json:"manifestDigest"`
	ManifestMediaType  string           `json:"manifestMediaType"`
	ManifestSize       int64            `json:"manifestSize"`
	ConfigDigest       string           `json:"configDigest"`
	ContainerCreatedAt time.Time        `json:"containerCreatedAt"`
	RecordedAt         time.Time        `json:"recordedAt"`
}

// ManifestBirthHistory returns the immutable CREATE record only while the
// node's journal epoch is current. A retired epoch or discontinuous journal
// must fail closed even when the associated historical bytes remain readable.
type ManifestBirthHistory interface {
	ReadManifestBirth(context.Context, ManifestBirthKey) (ManifestBirth, error)
}

// ManifestBirthClient pins the CREATE authority and the runtime lifetime this
// process may query. The authority may only answer with recorded CREATE facts.
type ManifestBirthClient struct {
	scope ManifestBirthScope
	owner *ownerhttp.Client
}

type manifestBirthRequest struct {
	Version   int              `json:"version"`
	RequestID string           `json:"requestId"`
	Key       ManifestBirthKey `json:"key"`
}

type manifestBirthResponse struct {
	Version   int           `json:"version"`
	RequestID string        `json:"requestId"`
	Birth     ManifestBirth `json:"birth"`
	ReadAt    time.Time     `json:"readAt"`
}

func NewManifestBirthClient(scope ManifestBirthScope, config ownerhttp.Config) (*ManifestBirthClient, error) {
	if !scope.valid() || config.Timeout <= 0 || config.Timeout > maxTimeout {
		return nil, ErrRuntimeConfig
	}
	config.Path = ManifestBirthPath
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxBirthMessage, maxBirthMessage
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, ErrRuntimeConfig
	}
	return &ManifestBirthClient{scope: scope, owner: owner}, nil
}

func (c *ManifestBirthClient) ReadManifestBirth(ctx context.Context, key ManifestBirthKey) (ManifestBirth, error) {
	if c == nil || c.owner == nil || key.Scope != c.scope || !key.valid() {
		return ManifestBirth{}, ErrRuntimeConfig
	}
	request := manifestBirthRequest{Version: 1, RequestID: uuid.NewString(), Key: key}
	raw, err := json.Marshal(request)
	if err != nil {
		return ManifestBirth{}, ErrRuntimeConfig
	}
	payload, err := jcs.Transform(raw)
	if err != nil {
		return ManifestBirth{}, ErrRuntimeConfig
	}
	start := time.Now()
	reply, err := c.owner.Post(ctx, payload)
	var response manifestBirthResponse
	if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(reply, &response) || response.Version != request.Version ||
		response.RequestID != request.RequestID || response.Birth.Key != key || !response.Birth.valid() ||
		response.ReadAt.Before(start.Add(-birthClockSkew)) || response.ReadAt.After(time.Now().Add(birthClockSkew)) ||
		response.ReadAt.Before(response.Birth.RecordedAt) {
		return ManifestBirth{}, ErrRuntimeUnavailable
	}
	return response.Birth, nil
}

func (s ManifestBirthScope) valid() bool {
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(s.ClusterID) &&
		jwsv1.ValidID(s.NodeUID) && jwsv1.ValidID(s.RuntimeEpoch) && validRuntimeIncarnation(s.RuntimeIncarnation)
}

func (k ManifestBirthKey) valid() bool {
	return k.Scope.valid() && jwsv1.ValidID(string(k.NamespaceUID)) && jwsv1.ValidID(string(k.PodUID)) &&
		containerdID.MatchString(k.SandboxID) && nameform.OK(k.ContainerName) && containerdID.MatchString(k.ContainerID)
}

func (b ManifestBirth) valid() bool {
	repo, digest, ok := strings.Cut(b.ImageReference, "@")
	expected := ExpectedImageConfig{Repository: repo, ManifestDigest: b.ManifestDigest, ConfigDigest: b.ConfigDigest}
	return b.Key.valid() && ok && digest == b.ManifestDigest && expected.reference() == b.ImageReference &&
		b.ManifestSize > 0 && b.ManifestSize <= maxContainerdBlobBytes &&
		(b.ManifestMediaType == containerdOCIManifest || b.ManifestMediaType == containerdDockerManifest) &&
		b.ContainerCreatedAt.Unix() > 0 && !b.RecordedAt.Before(b.ContainerCreatedAt)
}
