// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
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

func TestRuntimeLaunchRequiresCurrentExecOfExactManifestAttempt(t *testing.T) {
	for _, test := range []struct {
		name        string
		valid       bool
		mutate      func(*manifestFixture, *ContainerExec, *ContainerExec)
		unavailable int
		cancel      int
	}{
		{name: "same live exec and manifest", valid: true},
		{name: "launcher hash mismatch", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.LauncherSHA256 = strings.Repeat("c", 64)
		}},
		{name: "application hash mismatch", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.ApplicationSHA256 = strings.Repeat("c", 64)
		}},
		{name: "exec belongs to another attempt", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.Key.Attempt++
		}},
		{name: "exec belongs to another namespace lifetime", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.Key.NamespaceUID = "recreated"
		}},
		{name: "exec belongs to another runtime epoch", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.Key.Scope.RuntimeEpoch = "retired"
		}},
		{name: "exec belongs to another boot", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.BootID = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
		}},
		{name: "launcher exec predates process", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.ProcessStartBootNS = first.LauncherExecBootNS + 1
		}},
		{name: "application exec follows no launcher", mutate: func(_ *manifestFixture, first, _ *ContainerExec) {
			first.ApplicationExecBootNS = first.LauncherExecBootNS
		}},
		{name: "exec unavailable", unavailable: 1},
		{name: "exec becomes unavailable after CRI reread", unavailable: 2},
		{name: "exec process identity changes mid-observation", mutate: func(_ *manifestFixture, _, last *ContainerExec) {
			last.HostPID++
		}},
		{name: "CRI attempt changes", mutate: func(f *manifestFixture, _, _ *ContainerExec) {
			f.changedRuntime = true
		}},
		{name: "CREATE journal epoch retires", mutate: func(f *manifestFixture, _, _ *ContainerExec) {
			f.retiredEpoch = true
		}},
		{name: "native daemon is replaced", mutate: func(f *manifestFixture, _, _ *ContainerExec) {
			f.replacedDaemon = true
		}},
		{name: "canceled during final exec read", cancel: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newManifestFixture()
			first := newContainerExecFact()
			first.Key = fixture.birth.Key
			last := first
			pins := ExpectedExecutableDigests{LauncherSHA256: first.LauncherSHA256, ApplicationSHA256: first.ApplicationSHA256}
			if test.mutate != nil {
				test.mutate(fixture, &first, &last)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reads int
			exec := containerExecHistoryFunc(func(_ context.Context, key ManifestBirthKey) (ContainerExec, error) {
				reads++
				if key != fixture.birth.Key || fixture.historyCalls != reads || fixture.runtimeCalls != reads-1 ||
					fixture.peerCalls != 1 || fixture.nativeCalls != 1 {
					t.Fatalf("exec read %d for %+v out of order: CREATE=%d runtime=%d peer=%d native=%d", reads, key,
						fixture.historyCalls, fixture.runtimeCalls, fixture.peerCalls, fixture.nativeCalls)
				}
				if reads == test.cancel {
					cancel()
				}
				if reads == test.unavailable {
					return ContainerExec{}, ErrRuntimeUnavailable
				}
				if reads == 1 {
					return first, nil
				}
				return last, nil
			})
			reader := &RuntimeManifestReader{scope: fixture.scope, node: fixture.pod.NodeName, timeout: time.Second,
				runtime: fixture, container: manifestTestNative{fixture}, history: fixture, exec: exec, checkPeer: fixture.checkPeer}
			got, err := reader.ObserveLaunch(ctx, fixture.pod, "namespace", "app", fixture.expected, pins)
			if !test.valid {
				if !errors.Is(err, ErrRuntimeUnavailable) || got != (RuntimeLaunchObservation{}) {
					t.Fatalf("inconsistent launch returned %+v, %v", got, err)
				}
				return
			}
			identity := fixture.identity
			identity.NamespaceUID = fixture.birth.Key.NamespaceUID
			want := RuntimeLaunchObservation{RuntimeManifestObservation: RuntimeManifestObservation{Container: identity,
				Reference: fixture.birth.ImageReference, ManifestDigest: fixture.expected.ManifestDigest,
				ConfigDigest: fixture.expected.ConfigDigest, BirthRecordedAt: fixture.birth.RecordedAt}, Exec: first}
			if err != nil || got != want || reads != 2 || fixture.peerCalls != 2 {
				t.Fatalf("joined launch returned %+v, %v; exec=%d peer=%d", got, err, reads, fixture.peerCalls)
			}
		})
	}
}

func TestRuntimeLaunchRequiresTrustedExecutablePinsAndExplicitEnablement(t *testing.T) {
	fixture := newManifestFixture()
	reader := &RuntimeManifestReader{scope: fixture.scope, node: fixture.pod.NodeName, timeout: time.Second,
		runtime: fixture, container: manifestTestNative{fixture}, history: fixture, checkPeer: fixture.checkPeer}
	fact := newContainerExecFact()
	pins := ExpectedExecutableDigests{LauncherSHA256: fact.LauncherSHA256, ApplicationSHA256: fact.ApplicationSHA256}
	requireConfigError := func(name string, expected ExpectedExecutableDigests) {
		t.Helper()
		got, err := reader.ObserveLaunch(t.Context(), fixture.pod, "namespace", name, fixture.expected, expected)
		if !errors.Is(err, ErrRuntimeConfig) || got != (RuntimeLaunchObservation{}) || fixture.peerCalls != 0 {
			t.Fatalf("invalid launch configuration returned %+v, %v; peer=%d", got, err, fixture.peerCalls)
		}
	}
	requireConfigError("app", pins)
	reader.exec = containerExecHistoryFunc(func(_ context.Context, _ ManifestBirthKey) (ContainerExec, error) {
		t.Fatal("invalid launch configuration or manifest-only observation reached exec history")
		return ContainerExec{}, ErrRuntimeUnavailable
	})
	requireConfigError("sidecar", pins)
	requireConfigError("app", ExpectedExecutableDigests{ApplicationSHA256: pins.ApplicationSHA256})
	requireConfigError("app", ExpectedExecutableDigests{LauncherSHA256: pins.LauncherSHA256})
	requireConfigError("app", ExpectedExecutableDigests{LauncherSHA256: "sha256:" + pins.LauncherSHA256, ApplicationSHA256: pins.ApplicationSHA256})
	if got, err := reader.Observe(t.Context(), fixture.pod, "namespace", "app", fixture.expected); err != nil ||
		got.ManifestDigest != fixture.expected.ManifestDigest {
		t.Fatalf("manifest-only read with exec enabled returned %+v, %v", got, err)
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
	runtimeCalls, nativeCalls                    int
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
	f.runtimeCalls++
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
	n.fixture.nativeCalls++
	return n.fixture.native, nil
}
