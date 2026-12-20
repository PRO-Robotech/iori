// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMaterialOpenReadUsesTheFrozenOrderAndCapsPublication(t *testing.T) {
	fixture := setupMaterial(t)
	cfg := fixture.cfg
	cfg.Reader, cfg.ReadCurrent, cfg.ReadSecrets, cfg.VerifyWriters = WriterIdentity{}, nil, nil, nil
	readUntil := time.Now().Add(5 * time.Second).UTC()
	writerUntil := readUntil.Add(-time.Second)
	var calls int
	cfg.OpenRead = func(_ context.Context, order dborderowner.EffectOrder, query CNPGMaterialQuery) (CNPGMaterialReadSession, error) {
		calls++
		expected, ok := materialQuery(cfg.Namespace, fixture.order, materialTestPlan, fixture.accepted)
		if !ok || order != fixture.order || query != expected {
			t.Fatal("material reader received coordinates outside the frozen order")
		}
		return CNPGMaterialReadSession{Reader: fixture.cfg.Reader, ValidUntil: readUntil,
			ReadCurrent: fixture.cfg.ReadCurrent,
			ReadVerifiedSecrets: func(ctx context.Context, proof CNPGMaterialSourceProof) (CNPGMaterialSecrets, CNPGMaterialWriterApproval, error) {
				if proof.Order != fixture.order || proof.Reader != fixture.cfg.Reader || proof.PasswordSecret != fixture.material.Query.PasswordSecret {
					t.Fatal("writer provenance did not bind the reader and exact revision")
				}
				material, err := fixture.cfg.ReadSecrets(ctx, proof.SecretQuery())
				return material, CNPGMaterialWriterApproval{ValidUntil: writerUntil}, err
			}}, nil
	}
	authority, err := NewCNPGMaterialAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := authority.VerifyClaim(t.Context(), fixture.broker, fixture.claim)
	if err != nil || !proof.ValidUntil.Equal(writerUntil) || calls != 1 || fixture.currentCalls != 2 || fixture.tlsCalls != 1 {
		t.Fatalf("scoped material session did not retain the same reader or cap proof lifetime: %v, %v", proof.ValidUntil, err)
	}
	bad := fixture.order
	bad.Key.Scope.Address.EnvironmentID += "-foreign"
	if _, _, err := authority.read(t.Context(), bad, materialTestPlan); err == nil || calls != 1 {
		t.Fatal("foreign environment reached the material reader")
	}
}

func TestCNPGMaterialRefusesExpiredOrAmbiguousReadAuthority(t *testing.T) {
	for _, failure := range []string{"reader expired", "provenance expired", "both reader modes", "both writer modes"} {
		t.Run(failure, func(t *testing.T) {
			f := setupMaterial(t)
			cfg := f.cfg
			cfg.Reader, cfg.ReadCurrent, cfg.ReadSecrets, cfg.VerifyWriters = WriterIdentity{}, nil, nil, nil
			cfg.OpenRead = func(context.Context, dborderowner.EffectOrder, CNPGMaterialQuery) (CNPGMaterialReadSession, error) {
				expiry := time.Now().Add(time.Second)
				if failure == "reader expired" {
					expiry = time.Now().Add(-time.Second)
				}
				return CNPGMaterialReadSession{Reader: f.cfg.Reader, ValidUntil: expiry, ReadCurrent: f.cfg.ReadCurrent,
					ReadVerifiedSecrets: func(context.Context, CNPGMaterialSourceProof) (CNPGMaterialSecrets, CNPGMaterialWriterApproval, error) {
						return CNPGMaterialSecrets{}, CNPGMaterialWriterApproval{ValidUntil: time.Now().Add(-time.Second)}, nil
					}}, nil
			}
			switch failure {
			case "both reader modes":
				cfg.ReadCurrent = f.cfg.ReadCurrent
			case "both writer modes":
				cfg.VerifyWriters = f.cfg.VerifyWriters
			}
			authority, err := NewCNPGMaterialAuthority(cfg)
			if failure == "both reader modes" || failure == "both writer modes" {
				if err == nil {
					t.Fatal("material authority accepted ambiguous configuration")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := authority.VerifyClaim(t.Context(), f.broker, f.claim); err == nil || f.secrets != 0 || f.tlsCalls != 0 {
				t.Fatal("expired authority reached protected values or SQL")
			}
		})
	}
}
