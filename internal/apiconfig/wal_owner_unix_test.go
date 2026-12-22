//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"
)

func TestWALRejectsLegacyDirectKindBackend(t *testing.T) {
	directory := protectedFixtureDir(t)
	raw := `{
		"version": 1, "installationId": "iori-mvp", "profile": "kind-single-node", "timeout": "3s",
		"callerUri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api",
		"listen": {"address": ":10443", "certificateFile": "/unused/tls.crt", "keyFile": "/unused/tls.key", "clientCAFile": "/unused/client-ca.crt"},
		"kubernetes": {"origin": "https://127.0.0.1:1", "caFile": "/unused/kube-ca.crt", "tokenFile": "/unused/token",
			"namespace": "prt-iori", "name": "iori-mvp", "uid": ""},
		"kindInstallation": {"cluster": "iori-postgres", "nodeName": "iori-control-plane",
			"templateIdentity": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		"postgres": {"maxReplyAge": "30s", "peers": {"primary": {}, "standby": {}}}
	}`
	path := writeFile(t, directory, "wal-owner.json", []byte(raw), 0600)
	if _, _, err := OpenWALOwner(t.Context(), path); err == nil ||
		!strings.Contains(err.Error(), "require a separately running observation controller") {
		t.Fatalf("standalone accepted the old direct Kind backend: %v", err)
	}
	if _, _, err := OpenWALPublication(t.Context(), path); err == nil ||
		!strings.Contains(err.Error(), "WAL source does not match the configured controller role") {
		t.Fatalf("proxy accepted the old direct Kind backend: %v", err)
	}
}
