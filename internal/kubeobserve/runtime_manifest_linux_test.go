// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestManifestRequiresSameCreateRecordAndRuntimeLifetime(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*manifestFixture)
	}{
		{name: "exact native and CREATE"},
		{name: "native selected a different manifest with same config", mutate: func(f *manifestFixture) {
			f.native.ManifestDigest = "sha256:" + strings.Repeat("c", 64)
			f.native.ImageReference = f.expected.Repository + "@" + f.native.ManifestDigest
		}},
		{name: "historical native name rewritten", mutate: func(f *manifestFixture) {
			f.birth.ImageReference = "registry.test/different@" + f.birth.ManifestDigest
		}},
		{name: "history has wrong attempt", mutate: func(f *manifestFixture) { f.birth.Key.Attempt++ }},
		{name: "history belongs to another namespace lifetime", mutate: func(f *manifestFixture) { f.birth.Key.NamespaceUID = "recreated" }},
		{name: "late history capture", mutate: func(f *manifestFixture) { f.birth.RecordedAt = f.identity.StartedAt.Add(time.Nanosecond) }},
		{name: "different content descriptor size", mutate: func(f *manifestFixture) { f.native.ManifestSize++ }},
		{name: "different native creation", mutate: func(f *manifestFixture) {
			f.native.ContainerCreatedAt = f.native.ContainerCreatedAt.Add(time.Nanosecond)
		}},
		{name: "same Pod restarts", mutate: func(f *manifestFixture) { f.changedRuntime = true }},
		{name: "journal epoch retired mid-observation", mutate: func(f *manifestFixture) { f.retiredEpoch = true }},
		{name: "same IDs after daemon replacement", mutate: func(f *manifestFixture) { f.replacedDaemon = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newManifestFixture()
			if test.mutate != nil {
				test.mutate(fixture)
			}
			reader := &RuntimeManifestReader{
				scope: fixture.scope, node: fixture.pod.NodeName, timeout: time.Second,
				runtime: fixture, container: manifestTestNative{fixture}, history: fixture, checkPeer: fixture.checkPeer,
			}
			result, err := reader.Observe(t.Context(), fixture.pod, "namespace", "app", fixture.expected)
			if test.mutate == nil {
				if err != nil || result.ManifestDigest != fixture.expected.ManifestDigest || result.Container.NamespaceUID != "namespace" ||
					fixture.historyCalls != 2 || fixture.peerCalls != 2 {
					t.Fatalf("exact manifest result = %+v, %v; history=%d peer=%d", result, err, fixture.historyCalls, fixture.peerCalls)
				}
				return
			}
			if !errors.Is(err, ErrRuntimeUnavailable) || result != (RuntimeManifestObservation{}) {
				t.Fatalf("inconsistent attempt returned %+v, %v", result, err)
			}
		})
	}
}

func TestRuntimeSocketPinsActualProcessIncarnation(t *testing.T) {
	socket := filepath.Join(os.TempDir(), "iori-peer-"+uuid.NewString()[:8]+".sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := RuntimeConfig{Socket: socket, PeerUID: uint32(os.Getuid())}
	identity, err := RuntimeIncarnation(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if parts := strings.Split(identity, "."); len(parts) != 3 || parts[1] != strconv.Itoa(os.Getpid()) {
		t.Fatalf("identity does not bind Unix peer PID: %q", identity)
	}
	conn, err := (RuntimeConfig{Socket: socket, PeerUID: cfg.PeerUID, Incarnation: identity}).dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	stale := identity[:strings.LastIndexByte(identity, '.')+1] + "9999999999"
	if conn, err := (RuntimeConfig{Socket: socket, PeerUID: cfg.PeerUID, Incarnation: stale}).dial(t.Context()); !errors.Is(err, ErrRuntimeUnavailable) || conn != nil {
		t.Fatalf("accepted different daemon lifetime: %v, %v", conn, err)
	}
}

type manifestFixture struct {
	pod                                          Pod
	scope                                        ManifestBirthScope
	identity                                     RuntimeIdentity
	expected                                     ExpectedImageConfig
	birth                                        ManifestBirth
	native                                       ContainerdMetadataObservation
	changedRuntime, retiredEpoch, replacedDaemon bool
	historyCalls, peerCalls                      int
}

func newManifestFixture() *manifestFixture {
	created := time.Now().UTC().Add(-time.Hour)
	scope := ManifestBirthScope{InstallationID: "installation", ClusterID: "cluster", NodeUID: "node-uid", RuntimeEpoch: "epoch",
		RuntimeIncarnation: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.1.100"}
	pod := Pod{UID: "pod", NodeName: "node", ResourceVersion: "42"}
	expect := ExpectedImageConfig{Repository: "registry.test/app", ManifestDigest: "sha256:" + strings.Repeat("a", 64),
		ConfigDigest: "sha256:" + strings.Repeat("b", 64)}
	identity := RuntimeIdentity{
		PodUID: pod.UID, NodeName: pod.NodeName, ResourceVersion: pod.ResourceVersion,
		ContainerName: "app", ContainerID: strings.Repeat("d", 64), SandboxID: strings.Repeat("e", 64), Attempt: 2,
		StartedAt: created.Add(time.Second), RequestedImage: expect.reference(),
	}
	key := ManifestBirthKey{Scope: scope, NamespaceUID: "namespace", PodUID: pod.UID,
		ContainerName: identity.ContainerName, ContainerID: identity.ContainerID, SandboxID: identity.SandboxID, Attempt: identity.Attempt}
	birth := ManifestBirth{Key: key, ImageReference: expect.reference(), ManifestDigest: expect.ManifestDigest,
		ConfigDigest: expect.ConfigDigest, ManifestMediaType: "application/vnd.oci.image.manifest.v1+json",
		ManifestSize: 123, ContainerCreatedAt: created, RecordedAt: created.Add(time.Millisecond)}
	return &manifestFixture{pod: pod, scope: scope, identity: identity, expected: expect, birth: birth,
		native: ContainerdMetadataObservation{ContainerID: identity.ContainerID, SandboxID: identity.SandboxID,
			ImageReference: birth.ImageReference, ManifestDigest: birth.ManifestDigest, ConfigDigest: birth.ConfigDigest,
			ManifestMediaType: birth.ManifestMediaType, ManifestSize: birth.ManifestSize, ContainerCreatedAt: created}}
}

func (f *manifestFixture) ObserveImageConfig(context.Context, Pod, string, ExpectedImageConfig) (ImageConfigObservation, error) {
	return ImageConfigObservation{Container: f.identity, ConfigDigest: f.expected.ConfigDigest, ImageStoreReference: f.expected.reference()}, nil
}

func (f *manifestFixture) Observe(context.Context, Pod, string) (RuntimeIdentity, error) {
	result := f.identity
	if f.changedRuntime {
		result.Attempt++
	}
	return result, nil
}

func (f *manifestFixture) ReadManifestBirth(context.Context, ManifestBirthKey) (ManifestBirth, error) {
	f.historyCalls++
	if f.retiredEpoch && f.historyCalls == 2 {
		return ManifestBirth{}, ErrRuntimeUnavailable
	}
	return f.birth, nil
}

func (f *manifestFixture) checkPeer(context.Context) error {
	f.peerCalls++
	if f.replacedDaemon && f.peerCalls == 2 {
		return ErrRuntimeUnavailable
	}
	return nil
}

type manifestTestNative struct{ fixture *manifestFixture }

func (n manifestTestNative) Observe(context.Context, RuntimeIdentity, ExpectedImageConfig) (ContainerdMetadataObservation, error) {
	return n.fixture.native, nil
}
