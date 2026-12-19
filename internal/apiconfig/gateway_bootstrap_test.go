//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestGatewayEnrollmentTargetsValidateAllBindings(t *testing.T) {
	dir := protectedFixtureDir(t)
	for _, profile := range gatewayEnrollmentProfiles {
		writeGatewayTestEnrollment(t, dir, profile, nil)
	}
	targets, err := gatewayEnrollmentTargets(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, target := range targets {
		names = append(names, string(target.purpose))
		if filepath.Base(target.path) != string(target.purpose)+".json" {
			t.Fatalf("unexpected path for %s", target.purpose)
		}
	}
	if !reflect.DeepEqual(names, []string{"primary", "registration", "vault"}) {
		t.Fatalf("unexpected enrollment order %v", names)
	}
	vault := gatewayEnrollmentProfiles[2]
	writeGatewayTestEnrollment(t, dir, vault, func(cfg *portalEnrollmentConfig) { cfg.OpenBao.Mode = "verify" })
	if _, err := gatewayEnrollmentTargets(dir); err != nil {
		t.Fatalf("verify mode rejected: %v", err)
	}
	for _, test := range []struct {
		name  string
		alter func(*portalEnrollmentConfig)
	}{
		{"legacy", func(cfg *portalEnrollmentConfig) { cfg.Version = 1 }},
		{"missing OpenBao", func(cfg *portalEnrollmentConfig) { cfg.OpenBao = nil }},
		{"wrong purpose", func(cfg *portalEnrollmentConfig) { cfg.OpenBao.Purpose = "primary" }},
		{"wrong audience", func(cfg *portalEnrollmentConfig) { cfg.Audience = gatewayEnrollmentIssuer }},
		{"wrong selection", func(cfg *portalEnrollmentConfig) { cfg.SelectAudience = false }},
		{"wrong callback origin", func(cfg *portalEnrollmentConfig) { cfg.PortalOrigin = gatewayEnrollmentProfiles[0].origin }},
		{"wrong receipt", func(cfg *portalEnrollmentConfig) { cfg.Kubernetes.Receipt = "iori-api-oauth-primary-receipt" }},
		{"Kubernetes Secret delivery", func(cfg *portalEnrollmentConfig) { cfg.Kubernetes.Secret = "legacy-delivery" }},
		{"Kubernetes origin mismatch", func(cfg *portalEnrollmentConfig) { cfg.Kubernetes.Origin = "https://192.0.2.2:6443" }},
		{"alternate Kubernetes token", func(cfg *portalEnrollmentConfig) { cfg.Kubernetes.TokenFile = "/other/token" }},
		{"alternate Agent socket", func(cfg *portalEnrollmentConfig) { cfg.OpenBao.AgentSocket = "/other/agent.sock" }},
		{"alternate mint destination", func(cfg *portalEnrollmentConfig) { cfg.Mint.Address = "other.invalid:9091" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			writeGatewayTestEnrollment(t, dir, vault, test.alter)
			if targets, err := gatewayEnrollmentTargets(dir); err == nil || len(targets) != 0 {
				t.Fatalf("invalid final profile returned targets %v, err=%v", targets, err)
			}
		})
	}
}

func TestGatewayEnrollmentImagePaths(t *testing.T) {
	root := protectedFixtureDir(t)
	for _, dir := range []string{gatewayEnrollmentDir, gatewayEnrollmentKubernetes, filepath.Dir(platformsecrets.OAuthEnrollmentAgentSocket)} {
		if !strings.HasPrefix(dir, "/run/iori/") || filepath.Clean(dir) != dir {
			t.Fatalf("gateway mount traverses an unexpected parent: %s", dir)
		}
	}
	dir := filepath.Join(root, gatewayEnrollmentDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, profile := range gatewayEnrollmentProfiles {
		writeGatewayTestEnrollment(t, dir, profile, nil)
	}
	if _, err := gatewayEnrollmentTargets(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run", filepath.Join(root, "var/run")); err != nil {
		t.Fatal(err)
	}
	if _, err := gatewayEnrollmentTargets(filepath.Join(root, "var", gatewayEnrollmentDir)); err == nil ||
		err.Error() != "gateway OAuth enrollment configuration for primary: missing or unsafe projection" {
		t.Fatalf("unexpected result for symlinked parent: %v", err)
	}
	writeFile(t, dir, "primary.json", []byte(`{"private-field":"sensitive"}`), 0o600)
	if _, err := gatewayEnrollmentTargets(dir); err == nil ||
		err.Error() != "gateway OAuth enrollment configuration for primary: invalid JSON configuration" {
		t.Fatalf("missing sanitized diagnostic for invalid JSON: %v", err)
	}
}

func writeGatewayTestEnrollment(t *testing.T, dir string, profile gatewayEnrollmentProfile, alter func(*portalEnrollmentConfig)) {
	t.Helper()
	purpose := string(profile.purpose)
	cfg := portalEnrollmentConfig{
		Version:           2,
		InstallationID:    "iori-mvp",
		ClientName:        "iori-cli-" + purpose,
		PortalOrigin:      profile.origin,
		Issuer:            gatewayEnrollmentIssuer,
		Audience:          profile.audience,
		SelectAudience:    profile.selectAudience,
		BootstrapAudience: gatewayEnrollmentIssuer,
		IdentityURL:       gatewayEnrollmentIdentity,
		IdentityCAFile:    gatewayEnrollmentCA,
		Mint:              gatewayEnrollmentTLSPeer("mint"),
		Edge:              gatewayEnrollmentTLSPeer("edge"),
		OpenBao: &portalEnrollmentOpenBaoConfig{
			Purpose: profile.purpose, Mode: "install", AgentSocket: "/run/iori/bao-agent/oauth-enrollment.sock",
		},
	}
	cfg.Kubernetes.Origin = "https://192.0.2.1:6443"
	cfg.Kubernetes.Namespace = "prt-iori"
	cfg.Kubernetes.Release = "iori"
	cfg.Kubernetes.Receipt = "iori-api-oauth-" + purpose + "-receipt"
	cfg.Kubernetes.CAFile = gatewayEnrollmentKubernetes + "/ca.crt"
	cfg.Kubernetes.TokenFile = gatewayEnrollmentKubernetes + "/token"
	if alter != nil {
		alter(&cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, purpose+".json", raw, 0o600)
}

func TestGatewayAgentCommandUsesFixedInputAndNoAmbientCredentials(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "synthetic-token")
	t.Setenv("BAO_TOKEN", "synthetic-token")
	t.Setenv("BAO_CONFIG_PATH", "/untrusted")
	t.Setenv("HOME", "/untrusted")
	t.Setenv("PATH", "/untrusted")
	cmd := gatewayAgentCommand(t.Context())
	if !reflect.DeepEqual(cmd.Args, []string{"/usr/bin/bao", "agent", "-config=/etc/iori/bao-agent/agent.hcl"}) ||
		cmd.Path != "/usr/bin/bao" || cmd.Dir != "/" || !reflect.DeepEqual(cmd.Environ(), []string{"HOME=/etc/iori/bao-agent"}) ||
		cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		t.Fatal("Agent command has unexpected arguments, environment or streams")
	}
}

func TestGatewayEnrollmentStopsBeforeWritesOnAgentStartFailure(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	err := runGatewayEnrollment(t.Context(), gatewayTestTargets(), func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, missing)
	}, func(context.Context, string, string) error {
		t.Fatal("enrollment invoked when Agent failed to start")
		return nil
	})
	if err == nil || err.Error() != "could not start gateway OAuth enrollment Agent" {
		t.Fatalf("unexpected startup error %v", err)
	}
}

func TestGatewayEnrollmentOrdersCallsAndWaitsForAgentExit(t *testing.T) {
	for _, test := range []struct {
		name string
		mode string
	}{
		{"success", "stop"},
		{"enrollment failure", "stop"},
		{"cancel", "stop"},
		{"force stop after grace period", "ignore"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			childPath := filepath.Join(t.TempDir(), "child")
			var child *exec.Cmd
			var calls []string
			err := runGatewayEnrollment(ctx, gatewayTestTargets(), func(ctx context.Context) *exec.Cmd {
				child = gatewayTestAgent(ctx, childPath, test.mode)
				return child
			}, func(enrollmentCtx context.Context, path, receipt string) error {
				if receipt != "" {
					t.Fatal("unexpected local enrollment receipt")
				}
				awaitGatewayTestAgent(t, childPath)
				calls = append(calls, path)
				switch test.name {
				case "enrollment failure":
					return errors.New("synthetic private upstream detail")
				case "cancel":
					cancel()
					<-enrollmentCtx.Done()
					return enrollmentCtx.Err()
				}
				return nil
			})
			wantCalls := []string{"primary.json", "registration.json", "vault.json"}
			switch test.name {
			case "enrollment failure":
				wantCalls = wantCalls[:1]
				if err == nil || err.Error() != "gateway OAuth enrollment failed for primary" {
					t.Fatalf("unexpected enrollment failure %v", err)
				}
			case "cancel":
				wantCalls = wantCalls[:1]
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected cancellation error %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(calls, wantCalls) || child == nil || child.ProcessState == nil {
				t.Fatalf("unexpected enrollment calls %v or Agent was not reaped", calls)
			}
			if test.mode == "ignore" {
				if child.ProcessState.ExitCode() != -1 {
					t.Fatal("expected Agent that ignored SIGTERM to be killed")
				}
			} else if !child.ProcessState.Success() {
				t.Fatal("Agent did not exit gracefully")
			}
		})
	}
}

func TestGatewayEnrollmentCancelsWhenAgentExits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runGatewayEnrollment(ctx, gatewayTestTargets(), func(ctx context.Context) *exec.Cmd {
		return gatewayTestAgent(ctx, "", "exit")
	}, func(ctx context.Context, path, receipt string) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, errGatewayAgentStopped) {
		t.Fatalf("unexpected Agent exit error %v", err)
	}
}

func TestGatewayEnrollmentReportsSafePhaseForEachProfile(t *testing.T) {
	private := []string{"fixture-token", "oic-fixture-client", "/fixture/agent.sock", "fixture-response"}
	for _, test := range []struct {
		purpose platformsecrets.OAuthEnrollmentPurpose
		phase   kubeobserve.PortalEnrollmentPhase
		code    string
		calls   int
	}{
		{platformsecrets.OAuthPrimary, kubeobserve.PortalEnrollmentConfigMapClaim, "configmap-claim", 1},
		{platformsecrets.OAuthRegistration, kubeobserve.PortalEnrollmentCreateUnconfirmed, "create-unconfirmed", 2},
		{platformsecrets.OAuthVault, kubeobserve.PortalEnrollmentRecoveryCredentials, "recovery-credentials", 3},
	} {
		t.Run(string(test.purpose), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent-ready")
			var called []string
			err := runGatewayEnrollment(t.Context(), gatewayTestTargets(), func(ctx context.Context) *exec.Cmd {
				return gatewayTestAgent(ctx, path, "stop")
			}, func(_ context.Context, config, _ string) error {
				awaitGatewayTestAgent(t, path)
				called = append(called, config)
				if config != string(test.purpose)+".json" {
					return nil
				}
				return fmt.Errorf("%s: %w", strings.Join(private, " "), test.phase)
			})
			if !errors.Is(err, test.phase) || !strings.Contains(err.Error(), "for "+string(test.purpose)) ||
				!strings.Contains(err.Error(), "phase "+test.code) {
				t.Fatal("gateway error did not retain only the allowed profile and phase")
			}
			for _, value := range private {
				if strings.Contains(err.Error(), value) {
					t.Fatal("gateway exposed private upstream data")
				}
			}
			want := []string{"primary.json", "registration.json", "vault.json"}[:test.calls]
			if !reflect.DeepEqual(called, want) {
				t.Fatal("gateway attempted another enrollment after the reported failure")
			}
		})
	}
}

func TestGatewayEnrollmentRetainsCreateReconciliationOnCancellation(t *testing.T) {
	const private = "synthetic private interruption cause"
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New(private))
	err := gatewayEnrollmentFailure(ctx, platformsecrets.OAuthPrimary,
		errors.Join(errors.New(private), kubeobserve.PortalEnrollmentCreateUnconfirmed))
	if !errors.Is(err, kubeobserve.PortalEnrollmentCreateUnconfirmed) || !errors.Is(err, context.Canceled) ||
		!strings.Contains(err.Error(), "Reconcile the recorded Kaname Create attempt") || strings.Contains(err.Error(), private) {
		t.Fatal("gateway lost Create reconciliation guidance or exposed an interruption cause")
	}
	err = gatewayEnrollmentFailure(t.Context(), platformsecrets.OAuthPrimary, kubeobserve.PortalEnrollmentPhase(255))
	if err == nil || err.Error() != "gateway OAuth enrollment failed for primary" {
		t.Fatal("gateway accepted an unrecognized diagnostic")
	}
}

func TestGatewayEnrollmentAllowsOnlyTypedOpenBaoReadinessDiagnostic(t *testing.T) {
	const private = "http://localhost/private-identity?token=fixture-token"
	for _, tc := range []struct {
		name, suffix string
		cause        error
	}{
		{"typed readiness failure", " (Agent readiness: http-403)", portalOpenBaoAccessFailure{reason: platformsecrets.OAuthAgentForbidden}},
		{"unknown readiness failure", "", portalOpenBaoAccessFailure{reason: platformsecrets.OAuthAgentReadinessReason(255)}},
		{"untyped readiness text", "", fmt.Errorf("Agent readiness: http-403: %w", kubeobserve.PortalEnrollmentOpenBaoAccess)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := gatewayEnrollmentFailure(t.Context(), platformsecrets.OAuthPrimary, errors.Join(errors.New(private), tc.cause))
			want := "gateway OAuth enrollment failed for primary: " + kubeobserve.PortalEnrollmentOpenBaoAccess.Error() + tc.suffix
			if !errors.Is(err, kubeobserve.PortalEnrollmentOpenBaoAccess) || err.Error() != want {
				t.Fatal("gateway lost the phase or emitted a diagnostic outside the allowlist")
			}
		})
	}
}

func gatewayTestTargets() []gatewayEnrollmentTarget {
	targets := make([]gatewayEnrollmentTarget, 0, len(gatewayEnrollmentProfiles))
	for _, profile := range gatewayEnrollmentProfiles {
		targets = append(targets, gatewayEnrollmentTarget{purpose: profile.purpose, path: string(profile.purpose) + ".json"})
	}
	return targets
}

func gatewayTestAgent(ctx context.Context, readyPath, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGatewayBootstrapAgentChild$")
	cmd.Env = []string{"IORI_GATEWAY_TEST_AGENT=" + mode, "IORI_GATEWAY_TEST_READY=" + readyPath}
	return cmd
}

func TestGatewayBootstrapAgentChild(t *testing.T) {
	mode := os.Getenv("IORI_GATEWAY_TEST_AGENT")
	switch mode {
	case "":
		return
	case "exit":
		os.Exit(0)
	}
	signals := make(chan os.Signal, 1)
	if mode == "ignore" {
		signal.Ignore(syscall.SIGTERM)
	} else {
		signal.Notify(signals, syscall.SIGTERM)
	}
	if err := os.WriteFile(os.Getenv("IORI_GATEWAY_TEST_READY"), nil, 0o600); err != nil {
		os.Exit(2)
	}
	select {
	case <-signals:
		os.Exit(0)
	case <-time.After(20 * time.Second):
		os.Exit(2)
	}
}

func awaitGatewayTestAgent(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Agent child did not signal readiness")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGatewayAgentSocketCleanupOnlyUnlinksAnInactiveSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "iori-agent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "oauth-enrollment.sock")
	protected := filepath.Join(dir, "protected")
	if err := os.WriteFile(protected, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protected, path); err != nil {
		t.Fatal(err)
	}
	if err := clearGatewayAgentSocket(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("unexpected symlink cleanup error %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	listener.SetUnlinkOnClose(false)
	if err := clearGatewayAgentSocket(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("unexpected live socket cleanup error %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := clearGatewayAgentSocket(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale socket remains: %v", err)
	}
	if _, err := os.Stat(protected); err != nil {
		t.Fatal(err)
	}
}
