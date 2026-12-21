//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"fmt"
	"path/filepath"
	"testing"
)

func TestOpenUnifiedKindWALOwnerBeforePlacement(t *testing.T) {
	directory := t.TempDir()
	cert, key := writeInstallationCertificate(t, directory)
	raw := fmt.Sprintf(`{
		"version": 1, "installationId": "iori-mvp", "profile": "kind-single-node", "timeout": "3s",
		"callerUri": "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api",
		"listen": {"address": ":10443", "certificateFile": %q, "keyFile": %q, "clientCAFile": %q},
		"kubernetes": {"origin": "https://127.0.0.1:1", "caFile": %q, "tokenFile": %q,
			"namespace": "prt-iori", "name": "iori-mvp", "uid": ""},
		"kindInstallation": {"cluster": "iori-postgres", "nodeName": "iori-control-plane",
			"templateIdentity": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		"postgres": {"maxReplyAge": "30s", "peers": {"primary": {}, "standby": {}}}
	}`, cert, key, cert, cert, filepath.Join(directory, "absent-token"))
	path := writeFile(t, directory, "wal-owner.json", []byte(raw), 0600)
	server, release, err := OpenWALOwner(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if server.Handler == nil || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected a configured mTLS listener before WAL placement was available")
	}
}
