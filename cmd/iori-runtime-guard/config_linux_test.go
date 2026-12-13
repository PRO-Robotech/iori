// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/criguard"
)

func TestLoadProtectedRuntimeGuardConfig(t *testing.T) {
	root, err := os.MkdirTemp("", "iori-guard-config-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	path := filepath.Join(root, "guard.json")
	var rootUID uint32
	image := "registry.fixture/approved@sha256:" + strings.Repeat("c", 64)
	cfg := config{Version: 1, InstallationID: "fixture-installation", ClusterID: "cluster-a", NodeUID: "node-uid-a",
		Runtime:          runtimeConfig{Socket: "/run/containerd/private/containerd.sock", NodeName: "node-a", PeerUID: &rootUID},
		Frontend:         frontendConfig{Socket: "/run/iori-runtime-guard/kubelet.sock", ClientUID: &rootUID},
		JournalDirectory: "/var/lib/iori-runtime-guard", ScopeFile: "/run/iori-runtime-guard/scope.json", Timeout: "5s",
		BirthListener: birthListenerConfig{
			Listen: listenerConfig{Address: "127.0.0.1:8443", CertificateFile: "/etc/iori/tls/server.pem",
				KeyFile: "/etc/iori/tls/server.key", ClientCAFile: "/etc/iori/tls/reader-ca.pem"},
			PeerURI: "spiffe://fixture.iori/node/runtime-guard", CallerURI: "spiffe://fixture.iori/node/runtime-reader",
		},
		Kubernetes: kubernetesPolicyConfig{Origin: "https://kubernetes.fixture", CAFile: "/etc/iori/kube/ca.pem",
			TokenFile: "/etc/iori/kube/token", Namespaces: map[string]criguard.NamespacePolicy{"account-a": {UID: "namespace-a", Managed: true}}},
		ExecObservation: &execObservationConfig{Socket: "/run/iori-exec/hook.sock", BundleRoot: "/run/containerd/private/io.containerd.runtime.v2.task/k8s.io",
			RuntimeClass: "iori-exec", TerminalReaderURI: "spiffe://fixture.iori/node/job-exec-reader", LauncherSHA256: strings.Repeat("a", 64),
			Applications: map[string]execApplication{image: {Path: "/usr/bin/application", SHA256: strings.Repeat("b", 64)}},
		},
		JobPodCgroup: &jobPodCgroupConfig{Driver: "systemd", RuntimeClass: "iori-exec", RuntimeHandler: "iori-runc"},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(path)
	if err != nil || loaded.timeout != 5*time.Second || loaded.mutationTimeout != 2*time.Minute ||
		loaded.Runtime.PeerUID == nil || *loaded.Runtime.PeerUID != 0 || loaded.Frontend.ClientUID == nil || *loaded.Frontend.ClientUID != 0 {
		t.Fatalf("load protected configuration: %+v, %v", loaded, err)
	}
	if loaded.ExecObservation == nil || loaded.ExecObservation.RuntimeClass != cfg.ExecObservation.RuntimeClass ||
		loaded.ExecObservation.TerminalReaderURI != cfg.ExecObservation.TerminalReaderURI ||
		loaded.ExecObservation.observerConfig().Applications[image].SHA256 != cfg.ExecObservation.Applications[image].SHA256 {
		t.Fatalf("load protected exec configuration: %+v", loaded.ExecObservation)
	}
	if loaded.JobPodCgroup == nil || *loaded.JobPodCgroup != *cfg.JobPodCgroup {
		t.Fatalf("load protected Job Pod cgroup configuration: %+v", loaded.JobPodCgroup)
	}
	disabled := cfg
	disabled.JobPodCgroup = nil
	defaultConfig, err := json.Marshal(disabled)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, defaultConfig, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadConfig(path); err != nil || got.JobPodCgroup != nil {
		t.Fatalf("cgroup observation was not disabled by default: %+v, %v", got.JobPodCgroup, err)
	}

	for _, test := range []struct {
		name, old, replacement string
	}{
		{"unknown property", `"version": 1`, `"version": 1, "publicListener": {}`},
		{"duplicate nested property", `"clientUid": 0`, `"clientUid": 23, "clientUid": 0`},
		{"case-folded property", `"peerUid": 0`, `"peerUID": 0`},
		{"noninteger UID", `"clientUid": 0`, `"clientUid": 0.0`},
		{"omitted UID", ",\n    \"clientUid\": 0", ""},
		{"same socket directory", cfg.Frontend.Socket, "/run/containerd/private/kubelet.sock"},
		{"exec socket aliases runtime socket", cfg.ExecObservation.Socket, cfg.Runtime.Socket},
		{"invalid exec digest", cfg.ExecObservation.LauncherSHA256, "sha256:fake"},
		{"terminal reader aliases live reader", cfg.ExecObservation.TerminalReaderURI, cfg.BirthListener.CallerURI},
		{"invalid terminal reader URI", cfg.ExecObservation.TerminalReaderURI, "https://fixture.iori/reader"},
		{"different terminal runtime class", `"runtimeClass": "iori-exec"`, `"runtimeClass": "another-class"`},
		{"invalid cgroup driver", `"driver": "systemd"`, `"driver": "unified"`},
		{"implicit cgroup driver", `"driver": "systemd"`, `"driver": ""`},
		{"non-label runtime handler", `"runtimeHandler": "iori-runc"`, `"runtimeHandler": "iori.runc"`},
		{"ambiguous runtime handler", `"runtimeHandler": "iori-runc"`, `"runtimeHandler": "a", "runtimeHandler": "iori-runc"`},
		{"cgroup without terminal profile", "\n    \"terminalReaderUri\": \"spiffe://fixture.iori/node/job-exec-reader\",", ""},
		{"unpinned application", image, "registry.fixture/approved:latest"},
		{"scope points at config", cfg.ScopeFile, path},
		{"scope inside journal", cfg.ScopeFile, filepath.Join(cfg.JournalDirectory, "scope.json")},
		{"scope points at credential", cfg.ScopeFile, cfg.Kubernetes.TokenFile},
		{"unbounded read", `"timeout": "5s"`, `"timeout": "31s"`},
		{"unbounded mutation", `"timeout": "5s"`, `"timeout": "5s", "mutationTimeout": "11m"`},
		{"mutation shorter than read", `"timeout": "5s"`, `"timeout": "5s", "mutationTimeout": "1s"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutated := bytes.Replace(raw, []byte(test.old), []byte(test.replacement), 1)
			if bytes.Equal(raw, mutated) {
				t.Fatal("fixture mutation did not match")
			}
			if err := os.WriteFile(path, mutated, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatal("unsafe configuration was accepted")
			}
		})
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("group-writable configuration was accepted")
	}
}
