//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

// Only the public fields of the pinned Kind mirror Pod, with test identities.
const kindAuditMirror = `{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "kube-apiserver-db-test-control-plane",
    "namespace": "kube-system",
    "uid": "00000000-0000-4000-8000-0000000000b1",
    "annotations": {
      "kubernetes.io/config.mirror": "ef4b11ad65a6996bcdbb52cbdc4c01e6",
      "kubernetes.io/config.source": "file"
    }
  },
  "spec": {
    "nodeName": "db-test-control-plane",
    "hostNetwork": true,
    "containers": [
      {
        "name": "kube-apiserver",
        "image": "172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-apiserver:v1.37.0@sha256:01f809fd8e1fc928f22ea4e21aaee74f52f7feda0a0b9dacc539acb269e07ca3",
        "args": null,
        "command": [
          "kube-apiserver",
          "--audit-policy-file=/etc/kubernetes/iori-cnpg-audit.yaml",
          "--audit-log-path=/var/log/iori-cnpg-audit/private/events.jsonl",
          "--audit-log-format=json",
          "--audit-log-version=audit.k8s.io/v1",
          "--audit-log-mode=blocking-strict",
          "--audit-log-truncate-enabled=false",
          "--audit-log-maxsize=32",
          "--audit-log-maxbackup=2",
          "--audit-log-maxage=1"
        ],
        "volumeMounts": [
          {
            "mountPath": "/var/log/iori-cnpg-audit",
            "name": "iori-cnpg-events"
          },
          {
            "mountPath": "/etc/kubernetes/iori-cnpg-audit.yaml",
            "name": "iori-cnpg-policy",
            "readOnly": true
          }
        ]
      }
    ],
    "volumes": [
      {
        "hostPath": {
          "path": "/var/log/iori-cnpg-audit",
          "type": "DirectoryOrCreate"
        },
        "name": "iori-cnpg-events"
      },
      {
        "hostPath": {
          "path": "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml",
          "type": "File"
        },
        "name": "iori-cnpg-policy"
      }
    ]
  },
  "status": {
    "phase": "Running",
    "hostIP": "172.18.0.7",
    "podIP": "172.18.0.7",
    "containerStatuses": [
      {
        "name": "kube-apiserver",
        "imageID": "172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-apiserver@sha256:01f809fd8e1fc928f22ea4e21aaee74f52f7feda0a0b9dacc539acb269e07ca3",
        "started": true,
        "ready": true,
        "restartCount": 0,
        "state": {
          "running": {
            "startedAt": "2026-12-20T05:18:23Z"
          }
        }
      }
    ]
  }
}`

type kindControlPlaneRoundTrip func(*http.Request) (*http.Response, error)

func (r kindControlPlaneRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return r(req)
}

func TestCNPGKindAuditSamplesOneStaticAPIServer(t *testing.T) {
	const namespace = "00000000-0000-4000-8000-0000000000b2"
	root := protectedFixtureDir(t)
	policy, err := os.ReadFile("../../deploy/kind-mvp/prerequisites/node/cnpg-audit-policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plane := cnpgKindControlPlane{Node: "db-test-control-plane", Address: "172.18.0.7", PodUID: "00000000-0000-4000-8000-0000000000b1",
		PolicyFile: writeFile(t, root, "policy.yaml", policy, 0600)}
	pod := kindAuditMirror
	ns := `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"prt-cnpg","uid":"` + namespace + `","resourceVersion":"7"},"status":{"phase":"Active"}}`
	metrics := kindAuditIdle
	wrongMedia := false
	const origin = "https://172.18.0.7:6443"
	reads := 0
	client := &http.Client{Transport: kindControlPlaneRoundTrip(func(req *http.Request) (*http.Response, error) {
		reads++
		if req.Method != http.MethodGet || req.URL.Scheme+"://"+req.URL.Host != origin || req.URL.RawQuery != "" || req.Header.Get("Cache-Control") != "no-store" ||
			req.Header.Get("Authorization") != "Bearer example.only.fixture" {
			t.Fatalf("unexpected request to %s", req.URL.Path)
		}
		var body string
		media := "application/json"
		switch req.URL.Path {
		case cnpgKindAuditNamespacePath:
			body = ns
		case cnpgKindAuditPodPath + plane.Node:
			body = pod
		case "/metrics":
			if req.Header.Get("Accept") != "text/plain; version=0.0.4" {
				t.Fatal("no explicit Prometheus format")
			}
			body = metrics
			if !wrongMedia {
				media = "text/plain; version=0.0.4; charset=utf-8"
			}
		default:
			t.Fatalf("unexpected endpoint: %s", req.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{media}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	epoch := dbordereffect.CNPGNativeAuditCoverageEpoch{APIServer: dbordereffect.CNPGWriterGuardAPIServer{Origin: origin}, Namespace: dbordereffect.NamespaceTarget{NamespaceUID: namespace}}
	peer := cnpgKindAuditPeer{enrollment: plane, epoch: epoch, client: client, readToken: func(context.Context) (string, error) { return "example.only.fixture", nil }}
	s, err := peer.sample(t.Context())
	if err != nil || reads != 3 || s.ProcessStart.UnixMilli() != 1797743902690 || s.Epoch != epoch {
		t.Fatalf("wrong process sample: %+v %v", s, err)
	}
	for _, pair := range [][2]string{
		{plane.PodUID, "00000000-0000-4000-8000-0000000000ff"},
		{"blocking-strict", "blocking"}, {"--audit-log-truncate-enabled=false", "--audit-log-truncate-enabled=true"},
		{"--audit-log-format=json", "--audit-webhook-mode=blocking-strict"},
		{"\"restartCount\": 0", "\"restartCount\": 1"}, {"\"readOnly\": true", "\"readOnly\": false"},
		{"\"hostNetwork\": true", "\"hostNetwork\": false"}, {plane.Address, "172.18.0.4"}, {cnpgKindAuditImageDigest, "sha256:" + strings.Repeat("a", 64)},
		{"05:18:23Z", "06:18:23Z"}, {"kubernetes.io/config.mirror", "retired"},
	} {
		pod = strings.ReplaceAll(kindAuditMirror, pair[0], pair[1])
		if _, err := peer.sample(t.Context()); err == nil {
			t.Errorf("accepted change %q", pair[0])
		}
	}
	pod = kindAuditMirror
	wrongMedia = true
	if _, err := peer.sample(t.Context()); err == nil {
		t.Fatal("accepted ambiguous metrics")
	}
	wrongMedia = false
	ns = strings.Replace(ns, namespace, "00000000-0000-4000-8000-0000000000a3", 1)
	if _, err := peer.sample(t.Context()); err == nil {
		t.Fatal("accepted replacement namespace")
	}
	if err := os.WriteFile(plane.PolicyFile, append(policy, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if plane.validPolicy() {
		t.Fatal("accepted a changed audit policy")
	}
	if _, err := plane.open(t.Context(), time.Second); err == nil {
		t.Fatal("allowed incomplete enrollment")
	}
}
