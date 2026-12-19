// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestOpenBaoDatabaseDataIssuerRejectsNativeTTLAboveFencedRole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int
		wantErr bool
	}{
		{"bounded native TTL", 5, false},
		{"native TTL exceeds the role", 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := openBaoBindingCredentialsFixture(t, func(_ http.ResponseWriter, _ *http.Request, reply map[string]any) bool {
				reply["auth"].(map[string]any)["lease_duration"] = tc.seconds
				return false
			})
			profile, _, err := newOpenBaoBindingCertLogin(cfg, cfg.MountRead)
			if err != nil {
				t.Fatal(err)
			}
			endpoint := cfg.Vault.Origin + "/v1/auth/" + cfg.AuthMount + "/login"
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			token, expiry, err := profile.login(ctx, endpoint, cfg.Vault.Namespace, "1", 5*time.Second)
			if calls.Load() != 1 || tc.wantErr && (token != "" || !expiry.IsZero() || !errors.Is(err, ErrUnavailable)) ||
				!tc.wantErr && (token == "" || !time.Now().Before(expiry) || err != nil) {
				t.Fatal("cert login did not enforce the actual lifetime separately from its local deadline", err)
			}
		})
	}
}
