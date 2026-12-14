// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestSignBindingPermitUntil(t *testing.T) {
	now := time.Now()
	claim := dbordereffect.OpenBaoBindingClaim{Request: dborderowner.EffectRequest{RequestID: "test-request"}}

	for _, tc := range []struct {
		name       string
		validUntil time.Time
		expiresAt  time.Time
		wantError  error
		wantSign   bool
	}{
		{"within proof", now.Add(time.Minute), now.Add(30 * time.Second), nil, true},
		{"extends proof", now.Add(time.Minute), now.Add(61 * time.Second), dborderowner.ErrDenied, true},
		{"proof expired", now.Add(-time.Second), now.Add(time.Minute), dborderowner.ErrUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			signed, err := signBindingPermitUntil(context.Background(), claim, tc.validUntil,
				func(ctx context.Context, got dbordereffect.OpenBaoBindingClaim) (dbordereffect.SignedOpenBaoBindingPermit, error) {
					called = true
					deadline, ok := ctx.Deadline()
					if !ok || !deadline.Equal(tc.validUntil) || got != claim {
						t.Fatalf("signer did not receive the original claim and proof deadline")
					}
					return dbordereffect.SignedOpenBaoBindingPermit{
						Permit: dborderowner.EffectPermit{ExpiresAt: tc.expiresAt},
						Proof:  []byte("signed"),
					}, nil
				})
			if !errors.Is(err, tc.wantError) || called != tc.wantSign {
				t.Fatalf("err=%v, signer called=%v", err, called)
			}
			if tc.wantError == nil && (!signed.Permit.ExpiresAt.Equal(tc.expiresAt) || string(signed.Proof) != "signed") ||
				tc.wantError != nil && (len(signed.Proof) != 0 || !signed.Permit.ExpiresAt.IsZero()) {
				t.Fatalf("unexpected permit outcome")
			}
		})
	}
}
