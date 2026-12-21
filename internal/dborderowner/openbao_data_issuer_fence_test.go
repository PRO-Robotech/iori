// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestOpenBaoDatabaseDataIssuerValidatesFenceLease(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		edit   func(*OpenBaoDatabaseDataFenceLease)
		breaks bool
	}{
		{name: "exact current fence"},
		{name: "different attempt", edit: func(lease *OpenBaoDatabaseDataFenceLease) { lease.Request.Challenge[0] ^= 1 }, breaks: true},
		{name: "different role", edit: func(lease *OpenBaoDatabaseDataFenceLease) { lease.Request.Pin.Role = "other" }, breaks: true},
		{name: "different alias", edit: func(lease *OpenBaoDatabaseDataFenceLease) { lease.Request.Pin.Enrollment.AliasID = "other" }, breaks: true},
		{name: "different path", edit: func(lease *OpenBaoDatabaseDataFenceLease) { lease.Request.Pin.Path += "-other" }, breaks: true},
		{name: "past deadline", edit: func(lease *OpenBaoDatabaseDataFenceLease) { lease.ValidUntil = lease.IssuedAt.Add(-time.Second) }, breaks: true},
		{name: "beyond policy expiration", edit: func(lease *OpenBaoDatabaseDataFenceLease) {
			lease.ValidUntil = lease.Request.Pin.Enrollment.PolicyExpiresAt.Add(time.Second)
		}, breaks: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := openBaoDatabaseDataIssuer{config: OpenBaoDatabaseDataIssuerConfig{
				LeasePublicKey: public,
				ReadLease: func(_ context.Context, request OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
					now := time.Now().UTC()
					lease := OpenBaoDatabaseDataFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(12 * time.Second)}
					if tc.edit != nil {
						tc.edit(&lease)
					}
					body, err := OpenBaoDatabaseDataFenceProofBody(lease)
					if err != nil {
						return OpenBaoDatabaseDataSignedFenceLease{}, err
					}
					return OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(private, body)}, nil
				},
			}}
			pin := OpenBaoDatabaseDataFencePin{Role: "fixture-role", Path: "fixture/data/publication",
				Enrollment: OpenBaoDatabaseDataIssuerEnrollment{PolicyExpiresAt: time.Now().UTC().Add(20 * time.Second)}}
			validUntil, err := issuer.lease(t.Context(), pin)
			if tc.breaks && (!validUntil.IsZero() || !errors.Is(err, ErrUnavailable)) ||
				!tc.breaks && (err != nil || !time.Now().Before(validUntil)) {
				t.Fatal("issuer accepted incompatible fence evidence or rejected current evidence", err)
			}
		})
	}
}

// lease keeps the fence-only fixtures independent of the subsequent login.
func (i *openBaoDatabaseDataIssuer) lease(ctx context.Context, pin OpenBaoDatabaseDataFencePin) (time.Time, error) {
	signed, err := i.readFenceLease(ctx, OpenBaoDatabaseDataFenceRequest{Pin: pin, Challenge: [32]byte{1}})
	return signed.Lease.ValidUntil, err
}
