// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
)

func routeObservationInputFixture(native bool) map[string]any {
	r := fixedDeploymentFixtureConfig().Platform.Evidence.KubernetesReadback[1]
	binding := map[string]any{
		"native": native, "installationId": "iori-mvp", "workloadOwnerId": r.WorkloadOwnerID,
		"slotTargetId": r.WorkloadTargetID, "evidenceTargetId": r.EvidenceTargetID, "controllerId": "controller-a",
		"slot": r.Slot, "routeTargetId": r.RouteTargetID, "routeId": r.RouteID, "routeVersion": r.RouteVersion,
		"callerUri": "spiffe://test/route/assignment", "listenerUri": "spiffe://test/route/status",
		"timeout": "2s",
	}
	if native {
		binding["node"] = routeNodeIdentity{APIUID: 65532, GroupID: 65531}
	}
	return binding
}

func routeObservationTestFile(t *testing.T, cfg any) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, protectedFixtureDir(t), "config.json", raw, 0400)
}

func TestRouteObservationAPIHasNoInfrastructureMaterial(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	files := effectTestCertificate(t, dir, ca, caKey, "observation", "spiffe://test/route/status", x509.ExtKeyUsageServerAuth, 1900, "observation.test")
	listen := ControllerListener{Address: ":8443", ClientCAFile: ca, CertificateFile: files.CertificateFile, KeyFile: files.KeyFile}
	local, err := os.MkdirTemp("", "iori-route-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(local)
	for _, tc := range []struct {
		name        string
		native      bool
		path, other string
	}{
		{"slot", false, rolloutbridge.SamplePath, rolloutbridge.NativeSamplePath},
		{"native", true, rolloutbridge.NativeSamplePath, rolloutbridge.SamplePath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(local, tc.name, "api.sock")
			binding := routeObservationInputFixture(tc.native)
			if tc.native && os.Geteuid() > 0 && os.Getegid() > 0 {
				binding["node"] = routeNodeIdentity{APIUID: uint32(os.Geteuid()), GroupID: uint32(os.Getegid())}
			}
			cfg := map[string]any{"version": 1, "binding": binding, "listen": listen}
			server, release, err := openRouteObservationAPI(t.Context(), routeObservationTestFile(t, cfg), socket)
			if tc.native && (os.Geteuid() == 0 || os.Getegid() == 0) {
				if err == nil || server != nil || release != nil {
					t.Fatal("privileged process could serve the native API")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.Addr != listen.Address {
				t.Error("lost protected listener")
			}
			for _, probe := range []struct {
				method, path string
				status       int
			}{
				{http.MethodGet, tc.path, http.StatusMethodNotAllowed},
				{http.MethodPost, tc.path, http.StatusForbidden},
				{http.MethodPost, tc.other, http.StatusNotFound},
				{http.MethodPost, rolloutbridge.OrdinarySamplePath, http.StatusNotFound},
			} {
				out := httptest.NewRecorder()
				server.Handler.ServeHTTP(out, httptest.NewRequest(probe.method, probe.path, nil))
				if out.Code != probe.status {
					t.Errorf("%s %s: got %d", probe.method, probe.path, out.Code)
				}
			}
			release()
			for _, key := range []string{"kubernetes", "runtime", "audit", "controller", "publisher", "planOwner", "profileAuthority", "listener"} {
				bad := maps.Clone(cfg)
				bad[key] = map[string]any{}
				if s, closeAPI, err := openRouteObservationAPI(t.Context(), routeObservationTestFile(t, bad), socket); err == nil ||
					s != nil || closeAPI != nil || !strings.Contains(err.Error(), "unknown JSON property") {
					t.Fatalf("API accepted %q or opened its socket: %v", key, err)
				}
			}
			for _, badURI := range []string{"spiffe://test/route/other", binding["callerUri"].(string), ""} {
				foreign := maps.Clone(binding)
				foreign["listenerUri"] = badURI
				bad := maps.Clone(cfg)
				bad["binding"] = foreign
				if _, closeAPI, err := openRouteObservationAPI(t.Context(), routeObservationTestFile(t, bad), socket); err == nil {
					closeAPI()
					t.Fatalf("opened API as %q", badURI)
				}
			}
		})
	}
}

func TestRouteObservationNodePeersArePinned(t *testing.T) {
	var b routeObservationBinding
	raw, err := json.Marshal(routeObservationInputFixture(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	_, pin, err := b.compile()
	if err != nil {
		t.Fatal(err)
	}
	original := *b.Node
	for _, p := range []*routeNodeIdentity{nil, {}, {APIUID: original.APIUID}, {GroupID: original.GroupID},
		{APIUID: ^uint32(0), GroupID: original.GroupID}, {APIUID: original.APIUID, GroupID: ^uint32(0)}} {
		b.Node = p
		if _, _, err := b.compile(); err == nil {
			t.Fatalf("accepted invalid node identity %+v", p)
		}
	}
	for _, p := range []routeNodeIdentity{{APIUID: original.APIUID - 1, GroupID: original.GroupID}, {APIUID: original.APIUID, GroupID: original.GroupID - 1}} {
		b.Node = &p
		if _, other, err := b.compile(); err != nil || pin == other {
			t.Fatalf("identity not pinned: %+v %v", p, err)
		}
	}
	b.Native = false
	if _, _, err := b.compile(); err == nil {
		t.Fatal("slot accepted node privileges")
	}
	b.Node = nil
	if _, other, err := b.compile(); err != nil || pin == other {
		t.Fatal("incorrect ordinary slot binding")
	}
}

func TestRouteObservationControllerHoldsThePrivateReaders(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, _ := writeInstallationCertificate(t, dir)
	owner := func(name string) ReadOwner {
		cert, key := writeProfilePlanIdentity(t, "spiffe://test/client/"+name)
		return ReadOwner{Origin: "https://" + name + ".test", PeerURI: "spiffe://test/server/" + name,
			TLS: MTLS{CAFile: ca, CertificateFile: cert, KeyFile: key}}
	}
	binding := routeObservationInputFixture(false)
	cfg := map[string]any{
		"version": 1, "binding": binding,
		"kubernetes": samplerKubernetes{Origin: "https://kube.test", CAFile: ca, TokenFile: writeFile(t, dir, "kube", []byte("synthetic.kube.token"), 0600)},
		"planOwner":  owner("plan"), "routeOwner": owner("route"), "publisher": owner("publish"), "runtimeReader": owner("runtime"),
	}
	handler, release, err := openRoutedObservationController(routeObservationTestFile(t, cfg))
	if err != nil || handler == nil || release == nil {
		t.Fatalf("initialize route controller: %v", err)
	}
	defer release()
	if _, err := handler(t.Context(), []byte("{}"), nil); err == nil {
		t.Fatal("empty task was accepted")
	}
	for name, change := range map[string]func(map[string]any){
		"direct mTLS API": func(m map[string]any) { m["listener"] = workloadReadbackListener{} },
		"native":          func(m map[string]any) { m["binding"] = routeObservationInputFixture(true) },
		"caller as owner": func(m map[string]any) {
			r := m["publisher"].(ReadOwner)
			r.PeerURI = binding["callerUri"].(string)
			m["publisher"] = r
		},
		"publisher as reader": func(m map[string]any) { m["runtimeReader"] = m["publisher"] },
		"shared client": func(m map[string]any) {
			r := m["runtimeReader"].(ReadOwner)
			r.TLS = m["planOwner"].(ReadOwner).TLS
			m["runtimeReader"] = r
		},
		"internal proxy exception cannot reuse the API caller": func(m map[string]any) {
			b := maps.Clone(binding)
			b["callerUri"] = installationProxyInternalURI
			m["binding"] = b
			cert, key := writeProfilePlanIdentity(t, installationProxyInternalURI)
			m["routeOwner"] = ReadOwner{Origin: installationProxyFenceOrigin, PeerURI: installationProxyServerURI,
				TLS: MTLS{CAFile: ca, CertificateFile: cert, KeyFile: key}}
		},
		"API identity on controller": func(m map[string]any) {
			b := maps.Clone(binding)
			b["listenerUri"] = "spiffe://test/client/publish"
			m["binding"] = b
		},
		"no token": func(m map[string]any) { delete(m, "kubernetes") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := maps.Clone(cfg)
			change(bad)
			if h, closeController, err := openRoutedObservationController(routeObservationTestFile(t, bad)); err == nil || h != nil || closeController != nil {
				t.Fatalf("invalid observation controller opened: %v", err)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := RunInfrastructureController(ctx, routeObservationTestFile(t, cfg)); err == nil || ctx.Err() != nil {
		t.Fatalf("accepted uninstalled controller path: %v", err)
	}
}
