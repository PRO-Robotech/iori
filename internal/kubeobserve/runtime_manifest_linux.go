// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// RuntimeManifestConfig pins both local runtime readers and the independently
// authenticated CREATE journal for the same installed node.
type RuntimeManifestConfig struct {
	RuntimeConfig
	Scope      ManifestBirthScope
	BirthOwner ownerhttp.Config
}

// RuntimeManifestObservation verifies the selected manifest for the exact
// Running attempt. Readiness intervals and applied Vault bindings require
// their own independently corroborated observations.
type RuntimeManifestObservation struct {
	Container       RuntimeIdentity
	Reference       string
	ManifestDigest  string
	ConfigDigest    string
	BirthRecordedAt time.Time
}

type manifestRuntimeReader interface {
	Observe(context.Context, Pod, string) (RuntimeIdentity, error)
	ObserveImageConfig(context.Context, Pod, string, ExpectedImageConfig) (ImageConfigObservation, error)
}

type containerdManifestReader interface {
	Observe(context.Context, RuntimeIdentity, ExpectedImageConfig) (ContainerdMetadataObservation, error)
}

type RuntimeManifestReader struct {
	scope     ManifestBirthScope
	node      string
	timeout   time.Duration
	runtime   manifestRuntimeReader
	container containerdManifestReader
	history   ManifestBirthHistory
	checkPeer func(context.Context) error
	close     func() error
}

func NewRuntimeManifestReader(config RuntimeManifestConfig) (*RuntimeManifestReader, error) {
	if config.Incarnation != "" && config.Incarnation != config.Scope.RuntimeIncarnation {
		return nil, ErrRuntimeConfig
	}
	config.RuntimeConfig.Incarnation = config.Scope.RuntimeIncarnation
	history, err := NewManifestBirthClient(config.Scope, config.BirthOwner)
	if err != nil {
		return nil, err
	}
	runtime, err := NewRuntimeReader(config.RuntimeConfig)
	if err != nil {
		return nil, err
	}
	container, err := NewContainerdMetadataReader(config.RuntimeConfig)
	if err != nil {
		_ = runtime.Close()
		return nil, err
	}
	return &RuntimeManifestReader{scope: config.Scope, node: config.NodeName, timeout: config.Timeout,
		runtime: runtime, container: container, history: history,
		checkPeer: func(ctx context.Context) error { _, err := RuntimeIncarnation(ctx, config.RuntimeConfig); return err },
		close:     func() error { return errors.Join(container.Close(), runtime.Close()) }}, nil
}

func (r *RuntimeManifestReader) Close() error { return r.close() }

// Observe selects a Pod already obtained from the trusted Kubernetes API.
// namespaceUID must be independently verified against that Pod's namespace.
func (r *RuntimeManifestReader) Observe(ctx context.Context, pod Pod, namespaceUID UID, name string,
	expected ExpectedImageConfig,
) (RuntimeManifestObservation, error) {
	ref := expected.reference()
	if r == nil || r.runtime == nil || r.container == nil || r.history == nil || r.checkPeer == nil || !r.scope.valid() ||
		!jwsv1.ValidID(string(namespaceUID)) || ref == "" {
		return RuntimeManifestObservation{}, ErrRuntimeConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	if err := r.checkPeer(ctx); err != nil {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	first, err := r.runtime.ObserveImageConfig(ctx, pod, name, expected)
	current := first.Container
	key := ManifestBirthKey{Scope: r.scope, NamespaceUID: namespaceUID, PodUID: current.PodUID,
		SandboxID: current.SandboxID, ContainerName: current.ContainerName, ContainerID: current.ContainerID, Attempt: current.Attempt}
	if err != nil || !key.valid() || current.PodUID != pod.UID || current.ResourceVersion != pod.ResourceVersion ||
		current.NodeName != r.node || current.ContainerName != name || current.StartedAt.Unix() <= 0 ||
		current.RequestedImage != ref || first.ConfigDigest != expected.ConfigDigest || first.ImageStoreReference != ref {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	birth, err := r.history.ReadManifestBirth(ctx, key)
	if err != nil || !birth.valid() || birth.Key != key || birth.ImageReference != ref ||
		birth.ManifestDigest != expected.ManifestDigest || birth.ConfigDigest != expected.ConfigDigest || birth.RecordedAt.After(current.StartedAt) {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	native, err := r.container.Observe(ctx, current, expected)
	if err != nil || native.ContainerID != key.ContainerID || native.SandboxID != key.SandboxID ||
		native.ImageReference != birth.ImageReference || native.ManifestDigest != birth.ManifestDigest ||
		native.ConfigDigest != birth.ConfigDigest || native.ManifestMediaType != birth.ManifestMediaType ||
		native.ManifestSize != birth.ManifestSize || !native.ContainerCreatedAt.Equal(birth.ContainerCreatedAt) {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	last, err := r.runtime.Observe(ctx, pod, name)
	if err != nil || ctx.Err() != nil || current != last {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	// The CREATE authority checks the installed lifetime on each read. A
	// restart or journal discontinuity during the sample invalidates the join.
	confirmed, err := r.history.ReadManifestBirth(ctx, key)
	if err != nil || ctx.Err() != nil || confirmed != birth {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	if err := r.checkPeer(ctx); err != nil {
		return RuntimeManifestObservation{}, ErrRuntimeUnavailable
	}
	last.NamespaceUID = namespaceUID
	return RuntimeManifestObservation{Container: last, Reference: native.ImageReference, ManifestDigest: native.ManifestDigest,
		ConfigDigest: native.ConfigDigest, BirthRecordedAt: birth.RecordedAt}, nil
}
