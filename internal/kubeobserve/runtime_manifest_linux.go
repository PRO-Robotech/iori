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
	Scope       ManifestBirthScope
	BirthOwner  ownerhttp.Config
	ObserveExec bool // Enable the same owner's current exec read-back endpoint.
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

// ExpectedExecutableDigests pins both executables from trusted launch
// configuration. Digests are lowercase SHA-256 hex without a prefix.
type ExpectedExecutableDigests struct {
	LauncherSHA256    string
	ApplicationSHA256 string
}

// RuntimeLaunchObservation joins the exact manifest and the current kernel
// exec evidence for the same Running attempt.
type RuntimeLaunchObservation struct {
	RuntimeManifestObservation
	Exec ContainerExec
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
	exec      ContainerExecHistory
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
	var exec ContainerExecHistory
	if config.ObserveExec {
		client, err := NewContainerExecClient(config.Scope, config.BirthOwner)
		if err != nil {
			return nil, err
		}
		exec = client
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
		runtime: runtime, container: container, history: history, exec: exec,
		checkPeer: func(ctx context.Context) error { _, err := RuntimeIncarnation(ctx, config.RuntimeConfig); return err },
		close:     func() error { return errors.Join(container.Close(), runtime.Close()) }}, nil
}

func (r *RuntimeManifestReader) Close() error { return r.close() }

// RuntimeScope identifies the installed node and the guarded runtime lifetime.
func (r *RuntimeManifestReader) RuntimeScope() ManifestBirthScope {
	if r == nil {
		return ManifestBirthScope{}
	}
	return r.scope
}

// Observe selects a Pod already obtained from the trusted Kubernetes API.
// namespaceUID must be independently verified against that Pod's namespace.
func (r *RuntimeManifestReader) Observe(ctx context.Context, pod Pod, namespaceUID UID, name string,
	expected ExpectedImageConfig,
) (RuntimeManifestObservation, error) {
	result, err := r.observe(ctx, pod, namespaceUID, name, expected, nil)
	return result.RuntimeManifestObservation, err
}

// ObserveLaunch verifies the managed app container using an independently
// selected Pod and namespace UID as in Observe. The caller supplies the
// trusted executable pins for the expected image and launcher installation.
func (r *RuntimeManifestReader) ObserveLaunch(ctx context.Context, pod Pod, namespaceUID UID, name string,
	expected ExpectedImageConfig, launch ExpectedExecutableDigests,
) (RuntimeLaunchObservation, error) {
	if r == nil || r.exec == nil || name != "app" ||
		!execSHA256.MatchString(launch.LauncherSHA256) || !execSHA256.MatchString(launch.ApplicationSHA256) {
		return RuntimeLaunchObservation{}, ErrRuntimeConfig
	}
	return r.observe(ctx, pod, namespaceUID, name, expected, &launch)
}

func (r *RuntimeManifestReader) observe(ctx context.Context, pod Pod, namespaceUID UID, name string,
	expected ExpectedImageConfig, launch *ExpectedExecutableDigests,
) (RuntimeLaunchObservation, error) {
	ref := expected.reference()
	if r == nil || r.runtime == nil || r.container == nil || r.history == nil || r.checkPeer == nil || !r.scope.valid() ||
		!jwsv1.ValidID(string(namespaceUID)) || ref == "" {
		return RuntimeLaunchObservation{}, ErrRuntimeConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	if err := r.checkPeer(ctx); err != nil || ctx.Err() != nil {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	first, err := r.runtime.ObserveImageConfig(ctx, pod, name, expected)
	current := first.Container
	key := ManifestBirthKey{Scope: r.scope, NamespaceUID: namespaceUID, PodUID: current.PodUID,
		SandboxID: current.SandboxID, ContainerName: current.ContainerName, ContainerID: current.ContainerID, Attempt: current.Attempt}
	if err != nil || !key.valid() || current.PodUID != pod.UID || current.ResourceVersion != pod.ResourceVersion ||
		current.NodeName != r.node || current.ContainerName != name || current.StartedAt.Unix() <= 0 ||
		current.RequestedImage != ref || first.ConfigDigest != expected.ConfigDigest || first.ImageStoreReference != ref {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	birth, err := r.history.ReadManifestBirth(ctx, key)
	if err != nil || !birth.valid() || birth.Key != key || birth.ImageReference != ref ||
		birth.ManifestDigest != expected.ManifestDigest || birth.ConfigDigest != expected.ConfigDigest || birth.RecordedAt.After(current.StartedAt) {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	native, err := r.container.Observe(ctx, current, expected)
	if err != nil || native.ContainerID != key.ContainerID || native.SandboxID != key.SandboxID ||
		native.ImageReference != birth.ImageReference || native.ManifestDigest != birth.ManifestDigest ||
		native.ConfigDigest != birth.ConfigDigest || native.ManifestMediaType != birth.ManifestMediaType ||
		native.ManifestSize != birth.ManifestSize || !native.ContainerCreatedAt.Equal(birth.ContainerCreatedAt) {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	var exec ContainerExec
	if launch != nil {
		exec, err = r.exec.ReadContainerExec(ctx, key)
		if err != nil || ctx.Err() != nil || !exec.valid() || exec.Key != key ||
			exec.LauncherSHA256 != launch.LauncherSHA256 || exec.ApplicationSHA256 != launch.ApplicationSHA256 {
			return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
		}
	}
	last, err := r.runtime.Observe(ctx, pod, name)
	if err != nil || ctx.Err() != nil || current != last {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	// The CREATE authority checks the installed lifetime on each read. A
	// restart or journal discontinuity during the sample invalidates the join.
	confirmed, err := r.history.ReadManifestBirth(ctx, key)
	if err != nil || ctx.Err() != nil || confirmed != birth {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	if launch != nil {
		// The exec authority rechecks task liveness and kernel continuity on
		// each read. Confirm the same fact after the CRI and CREATE rereads.
		confirmed, err := r.exec.ReadContainerExec(ctx, key)
		if err != nil || ctx.Err() != nil || confirmed != exec {
			return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
		}
	}
	if err := r.checkPeer(ctx); err != nil || ctx.Err() != nil {
		return RuntimeLaunchObservation{}, ErrRuntimeUnavailable
	}
	last.NamespaceUID = namespaceUID
	return RuntimeLaunchObservation{
		RuntimeManifestObservation: RuntimeManifestObservation{Container: last, Reference: native.ImageReference,
			ManifestDigest: native.ManifestDigest, ConfigDigest: native.ConfigDigest, BirthRecordedAt: birth.RecordedAt},
		Exec: exec,
	}, nil
}
