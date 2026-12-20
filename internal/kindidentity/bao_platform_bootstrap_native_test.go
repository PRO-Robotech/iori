// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenBaoPlatformBootstrapOnPersistentStorage(t *testing.T) {
	binary := os.Getenv("IORI_TEST_OPENBAO_2_7_3")
	if binary == "" {
		t.Skip("set IORI_TEST_OPENBAO_2_7_3 to a local OpenBao 2.7.3 binary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	bao, start := persistentOpenBaoFixture(t, ctx, binary)
	defer bao.http.CloseIdleConnections()
	stop := start()
	defer func() { stop() }()

	f, _, kube := newShamirFixture(t)
	f.mu.Lock()
	f.nativeStorage = &bao
	f.restoreCredential = "fixture-read-only"
	localAPI := *kube
	localAPI.token = f.restoreCredential
	f.mu.Unlock()
	if err := bao.restore(ctx, &localAPI); err != nil {
		t.Fatal(err)
	}
	var firstRoot string
	prepare := func() (initialSetup, error) {
		return func(ctx context.Context, root string) error {
			firstRoot = root
			return bao.call(ctx, http.MethodPost, "sys/mounts/bootstrap-check", root, []byte(`{"type":"kv","options":{"version":"2"}}`), nil)
		}, nil
	}
	if err := bao.start(ctx, kube, prepare); err != nil {
		t.Fatal(err)
	}
	snapshot, err := kube.readShares(ctx)
	if err != nil || !completedShamirSecret(snapshot) {
		t.Fatal("native bootstrap did not persist the original completed shares")
	}
	defer snapshot.Data.wipe()
	if err := bao.call(ctx, http.MethodGet, "auth/token/lookup-self", firstRoot, nil, nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatal("native bootstrap left its initial root active")
	}
	firstRoot = ""
	stop()
	bao.http.CloseIdleConnections()
	stop = start()
	unrequested := func() (initialSetup, error) { return nil, errors.New("bootstrap was invoked for persisted storage") }
	if err := bao.start(ctx, kube, unrequested); err == nil || !strings.Contains(err.Error(), "waiting for the local OpenBao restart hook") {
		t.Fatal("remote controller did not defer existing-storage unseal to the local hook")
	}
	if err := bao.restore(ctx, &localAPI); err != nil {
		t.Fatal(err)
	}
	if err := bao.start(ctx, kube, unrequested); err != nil {
		t.Fatal(err)
	}
	current, err := kube.readShares(ctx)
	if err != nil || current.Metadata.UID != snapshot.Metadata.UID || current.Metadata.ResourceVersion != snapshot.Metadata.ResourceVersion ||
		current.Metadata.Annotations[shamirCluster] != snapshot.Metadata.Annotations[shamirCluster] {
		t.Fatal("restart changed the persistent Shamir identity")
	}
	defer current.Data.wipe()
	var state struct {
		Version string `json:"version"`
	}
	if err := bao.call(ctx, http.MethodGet, "sys/health", "", nil, &state); err != nil || state.Version != "2.7.3" {
		t.Fatal("expected the native OpenBao 2.7.3 health endpoint after restart")
	}
}

func persistentOpenBaoFixture(t *testing.T, ctx context.Context, binary string) (baoClient, func() func()) {
	t.Helper()
	dir := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	config := filepath.Join(dir, "server.hcl")
	hcl := fmt.Sprintf("disable_mlock = true\napi_addr = \"http://%s\"\nstorage \"pebbledb\" {\n path = %q\n}\nlistener \"tcp\" {\n address = %q\n tls_disable = true\n}\n", address, filepath.Join(dir, "storage"), address)
	if err := os.WriteFile(config, []byte(hcl), 0o600); err != nil {
		t.Fatal(err)
	}
	return baoClient{"http://" + address, &http.Client{Timeout: time.Second, Transport: &http.Transport{}}}, func() func() {
		serverCtx, shutdown := context.WithCancel(ctx)
		cmd := exec.CommandContext(serverCtx, binary, "server", "-config="+config)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
		if err := cmd.Start(); err != nil {
			shutdown()
			t.Fatal(err)
		}
		return func() {
			if cmd.Process.Signal(os.Interrupt) != nil {
				shutdown()
			}
			_ = cmd.Wait()
			shutdown()
		}
	}
}
