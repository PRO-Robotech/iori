// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestGatewayOAuthControllerProfiles(t *testing.T) {
	delivery := kubeobserve.PortalEnrollmentConfig{Namespace: "prt-iori", ReleaseName: "iori", InstallationID: "iori-mvp"}
	for i, expected := range []struct {
		purpose, portal, audience string
		selectAudience            bool
	}{
		{"primary", "https://iori-api.prt-iori.svc.cluster.local", "https://iori-api.prt-iori.svc.cluster.local", false},
		{"registration", "https://iori-registration-login.prt-iori.svc.cluster.local", "https://kaname.prt-kaname.svc.cluster.local:9096", true},
		{"vault", "https://iori-vault-portal.prt-iori.svc.cluster.local", "https://openbao.prt-openbao.svc.cluster.local:8200", true},
	} {
		profile := gatewayEnrollmentProfiles[i]
		t.Run(expected.purpose, func(t *testing.T) {
			cfg := gatewayOAuthConfig(delivery, profile)
			if string(cfg.Purpose) != expected.purpose || cfg.ReceiptName != "iori-api-oauth-"+expected.purpose+"-receipt" ||
				cfg.ClientName != "iori-cli-"+expected.purpose || cfg.PortalOrigin != expected.portal ||
				cfg.Audience != expected.audience || profile.selectAudience != expected.selectAudience ||
				cfg.Namespace != "prt-iori" || cfg.ReleaseName != "iori" || cfg.InstallationID != "iori-mvp" || cfg.SecretName != "" {
				t.Fatal("invalid installed OAuth authority")
			}
		})
	}
}

func TestGatewayOAuthBrowserSelection(t *testing.T) {
	const env = "IORI_GATEWAY_BROWSER_ORIGIN"
	const origin = "https://iori-console.prt-iori.svc.cluster.local"
	t.Setenv(env, "")
	if err := os.Unsetenv(env); err != nil {
		t.Fatal(err)
	}
	profiles, err := configuredGatewayOAuthProfiles()
	if err != nil || !slices.Equal(profiles, gatewayEnrollmentProfiles[:]) || len(profiles) != 3 {
		t.Fatalf("unexpected default OAuth profiles: %v, %v", profiles, err)
	}
	for _, value := range []string{"", origin + "/", origin + ":443", " " + origin, "https://example.test"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(env, value)
			err := ReconcileGatewayOAuth(t.Context(), "invalid-kubernetes-origin")
			if err == nil || err.Error() != "invalid gateway browser OAuth origin" {
				t.Fatalf("unexpected browser origin result: %v", err)
			}
		})
	}
	t.Setenv(env, origin)
	profiles, err = configuredGatewayOAuthProfiles()
	if err != nil || len(profiles) != 4 || !slices.Equal(profiles[:3], gatewayEnrollmentProfiles[:]) {
		t.Fatalf("unexpected browser OAuth profiles: %v, %v", profiles, err)
	}
	profile := profiles[3]
	config := gatewayOAuthConfig(kubeobserve.PortalEnrollmentConfig{}, profile)
	if config.Purpose != platformsecrets.OAuthBrowser || config.ReceiptName != "iori-gateway-browser-oauth-receipt" ||
		config.ClientName != "iori-gateway-browser" || config.PortalOrigin != origin ||
		config.Audience != "https://iori-api.prt-iori.svc.cluster.local" || config.Mode != platformsecrets.ModeBootstrap ||
		config.SecretName != "" || !profile.selectAudience {
		t.Fatalf("invalid browser OAuth profile: %+v", config)
	}
}

func TestGatewayOAuthBrowserReceiptCollisions(t *testing.T) {
	t.Setenv("IORI_GATEWAY_BROWSER_ORIGIN", "https://iori-console.prt-iori.svc.cluster.local")
	profiles, err := configuredGatewayOAuthProfiles()
	if err != nil {
		t.Fatal(err)
	}
	delivery := kubeobserve.PortalEnrollmentConfig{}
	ids := map[platformsecrets.OAuthEnrollmentPurpose]string{
		platformsecrets.OAuthPrimary:      "oic-00000000000000001",
		platformsecrets.OAuthRegistration: "oic-00000000000000002",
		platformsecrets.OAuthVault:        "oic-00000000000000003",
	}
	read := func(_ context.Context, cfg kubeobserve.OpenBaoPortalEnrollmentConfig) (string, error) {
		if id := ids[cfg.Purpose]; id != "" {
			return id, nil
		}
		return "", kubeobserve.ErrPortalOAuthReceiptPending
	}
	pending, err := pendingGatewayOAuthReceipts(t.Context(), delivery, profiles, read)
	if err != nil || len(pending) != 1 || pending[0].purpose != platformsecrets.OAuthBrowser {
		t.Fatalf("unexpected pending receipts: %v, %v", pending, err)
	}
	for _, profile := range gatewayEnrollmentProfiles {
		ids[platformsecrets.OAuthBrowser] = ids[profile.purpose]
		if _, err := pendingGatewayOAuthReceipts(t.Context(), delivery, profiles, read); err == nil {
			t.Fatalf("accepted browser OAuth client ID shared with %s", profile.purpose)
		}
	}
	ids[platformsecrets.OAuthBrowser] = "oic-00000000000000004"
	if pending, err := pendingGatewayOAuthReceipts(t.Context(), delivery, profiles, read); err != nil || len(pending) != 0 {
		t.Fatalf("distinct receipts failed: %v, %v", pending, err)
	}
}

func TestGatewayOAuthPreparationRequiresEnoughTimeToPublish(t *testing.T) {
	var spec kanameauthority.InteractiveClientSpec
	prepares, releases := 0, 0
	prepare := func(context.Context, kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
		prepares++
		return func() (kanameauthority.InteractiveClientCredentials, error) {
			t.Fatal("preparing the client must not create it")
			return kanameauthority.InteractiveClientCredentials{}, nil
		}, func() { releases++ }, nil
	}
	guarded := gatewayOAuthPreparation(prepare)
	short, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, ctx := range []context.Context{context.Background(), short} {
		create, finish, err := guarded(ctx, spec)
		if create != nil || finish != nil || !errors.Is(err, errGatewayOAuthWindow) || prepares != 0 {
			t.Fatalf("preparation accepted an unbounded or short attempt: %v", err)
		}
	}
	fresh, stop := context.WithTimeout(t.Context(), 3*time.Minute)
	defer stop()
	create, finish, err := guarded(fresh, spec)
	if err != nil || create == nil || finish == nil || prepares != 1 {
		t.Fatalf("fresh attempt did not prepare the OAuth client: %v", err)
	}
	finish()

	expired := gatewayOAuthPreparation(func(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
		create, finish, err := prepare(ctx, spec)
		stop()
		return create, finish, err
	})
	create, finish, err = expired(fresh, spec)
	if create != nil || finish == nil || !errors.Is(err, errGatewayOAuthWindow) || prepares != 2 {
		t.Fatalf("a canceled preparation exposed the client creator: %v", err)
	}
	finish()
	if releases != 2 {
		t.Fatal("prepared Kaname sessions must be released")
	}
}

func TestGatewayOAuthKubernetesOriginRejectsFallback(t *testing.T) {
	for _, origin := range []string{
		"http://10.244.0.1:6443", "https://kubernetes.default.svc:443", "https://10.244.0.1:6443/path",
		"https://10.244.0.1:6443?token=outside", "https://127.0.0.1:6443", "https://[::ffff:10.244.0.1]:6443",
		"https://[fe80::1%eth0]:6443",
	} {
		if _, err := gatewayOAuthDelivery(origin); err == nil || !strings.Contains(err.Error(), "invalid Kubernetes API origin") {
			t.Fatalf("accepted unexpected Kubernetes API origin %q: %v", origin, err)
		}
	}
}
