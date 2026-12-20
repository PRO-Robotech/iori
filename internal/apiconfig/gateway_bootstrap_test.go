// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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
