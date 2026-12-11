// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestNativeOwnerRejectsMixedEnrollmentBeforeDatabaseOpen(t *testing.T) {
	cfg := NativeOwnerConfig{}
	cfg.Registry.ClusterID = "enrolled-cluster"
	if _, err := OpenNativeOwner(t.Context(), cfg); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("startup did not reject a foreign CNPG cluster: %v", err)
	}

	ns := dbordereffect.NamespaceTarget{ClusterID: cfg.Registry.ClusterID}
	cfg.CNPG.Writer.Namespace, cfg.CNPG.Admission.Namespace, cfg.CNPG.Observer.Namespace = ns, ns, ns
	cfg.OpenBao.Material.Namespace = ns
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	otherSeed := make([]byte, ed25519.SeedSize)
	otherSeed[0] = 1
	cfg.OpenBao.IssuanceSigningKey = key
	cfg.OpenBao.IssuanceVerificationKey = ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)
	if _, err := OpenNativeOwner(t.Context(), cfg); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("startup did not reject mismatched issuance keys: %v", err)
	}

	cfg.OpenBao.IssuanceVerificationKey = key.Public().(ed25519.PublicKey)
	if _, err := OpenNativeOwner(t.Context(), cfg); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("startup did not require the installed CNPG writer guard: %v", err)
	}
}
