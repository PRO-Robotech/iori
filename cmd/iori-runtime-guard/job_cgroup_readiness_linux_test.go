// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestJobCgroupKubernetesReadinessRequiresExactNodeAndClass(t *testing.T) {
	for _, tc := range []struct {
		name, uid, handler string
		classRedirect      bool
		want               bool
	}{
		{name: "trusted node and class", uid: "node-uid", handler: "iori-runc", want: true},
		{name: "replaced node", uid: "new-node-uid", handler: "iori-runc"},
		{name: "wrong handler", uid: "node-uid", handler: "unobserved"},
		{name: "redirected class", uid: "node-uid", handler: "iori-runc", classRedirect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" || r.URL.RawQuery != "" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v1/nodes/node-a":
					_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Node","metadata":{"name":"node-a","uid":%q}}`, tc.uid)
				case "/apis/node.k8s.io/v1/runtimeclasses/iori-exec":
					if tc.classRedirect {
						http.Redirect(w, r, "/redirect-class", http.StatusFound)
						return
					}
					_, _ = fmt.Fprintf(w, `{"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"iori-exec","uid":"class-uid"},"handler":%q}`, tc.handler)
				case "/redirect-class":
					t.Error("readiness followed an untrusted redirect")
					w.WriteHeader(http.StatusForbidden)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			root := t.TempDir()
			caFile, tokenFile := filepath.Join(root, "ca.crt"), filepath.Join(root, "token")
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			if err := os.WriteFile(caFile, ca, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(tokenFile, []byte("fixture-token\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := config{
				Runtime: runtimeConfig{NodeName: "node-a"}, NodeUID: "node-uid", timeout: 2 * time.Second,
				Kubernetes:   kubernetesPolicyConfig{Origin: server.URL, CAFile: caFile, TokenFile: tokenFile},
				JobPodCgroup: &jobPodCgroupConfig{RuntimeClass: "iori-exec", RuntimeHandler: "iori-runc"},
			}
			if err := checkJobCgroupKubernetes(t.Context(), cfg); (err == nil) != tc.want {
				t.Fatalf("Kubernetes cgroup readiness = %v, success expected %v", err, tc.want)
			}
		})
	}
}

func TestJobCgroupRuntimeReadinessRequiresExactDriversAndHandler(t *testing.T) {
	for _, tc := range []struct {
		name, driver, runtimeType, sandboxer, options string
		global                                        *cri.LinuxRuntimeConfiguration
		handler                                       string
		ready                                         bool
		wantDriver, wantHandler                       bool
	}{
		{"systemd", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_SYSTEMD}, "iori-runc", true, true, true},
		{"cgroupfs", "cgroupfs", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":false}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, true, true},
		{"absent global config", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			nil, "iori-runc", true, false, true},
		{"different global driver", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, false, true},
		{"different handler driver", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":false}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"implicit handler driver", "cgroupfs", "io.containerd.runc.v2", "podsandbox", `{}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, true, false},
		{"other shim", "systemd", "io.other.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"other sandboxer", "systemd", "io.containerd.runc.v2", "shim", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"missing registered handler", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "unobserved", true, true, false},
		{"runtime not ready", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := jobPodCgroupConfig{RuntimeHandler: "iori-runc", Driver: tc.driver}
			body := fmt.Sprintf(`{"containerd":{"runtimes":{"iori-runc":{"runtimeType":%q,"sandboxer":%q,"options":%s}}}}`,
				tc.runtimeType, tc.sandboxer, tc.options)
			status := &cri.StatusResponse{
				Status:          &cri.RuntimeStatus{Conditions: []*cri.RuntimeCondition{{Type: cri.RuntimeReady, Status: tc.ready}}},
				RuntimeHandlers: []*cri.RuntimeHandler{{Name: tc.handler}},
				Info:            map[string]string{"config": body},
			}
			if got := cfg.matchesRuntimeDriver(tc.global); got != tc.wantDriver {
				t.Fatalf("CRI driver match = %v, want %v", got, tc.wantDriver)
			}
			if got := cfg.matchesRuntimeHandler(status); got != tc.wantHandler {
				t.Fatalf("CRI handler match = %v, want %v", got, tc.wantHandler)
			}
		})
	}
}
