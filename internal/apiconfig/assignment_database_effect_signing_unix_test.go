//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/base64"
	"errors"
	"os"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
)

func TestAssignmentDatabaseEffectSigningLoadsDistinctPinnedRoles(t *testing.T) {
	dir := protectedFixtureDir(t)
	key := func(role string) assignmentDatabaseEffectSigningRole {
		t.Helper()
		public, private := databaseOrderGuardKey(t)
		return assignmentDatabaseEffectSigningRole{Issuer: "database-authority", KeyID: role,
			SeedFile:      writeFile(t, dir, role+".seed", private.Seed(), 0600),
			PublicKeyFile: writeFile(t, dir, role+".pub", []byte(base64.RawURLEncoding.EncodeToString(public)), 0600)}
	}
	profile := assignmentDatabaseEffectSigning{Permit: key("permit"), Outcome: key("outcome"),
		Resources: key("resources"), Publication: key("publication")}
	public, _ := databaseOrderGuardKey(t)
	pins := map[dborderproof.Role]dborderproof.VerificationKey{
		dborderproof.AdmissionRole: {Issuer: "admission-authority", KeyID: "admission", PublicKey: public},
	}
	for _, tc := range []struct {
		name     string
		change   func(*assignmentDatabaseEffectSigning)
		reserved []string
		want     error
	}{
		{name: "exact file identities"},
		{name: "permit also names the Outcome seed", change: func(c *assignmentDatabaseEffectSigning) { c.Outcome.SeedFile = c.Permit.SeedFile },
			want: dborderowner.ErrInvalid},
		{name: "existing role identity", change: func(c *assignmentDatabaseEffectSigning) { c.Outcome.KeyID = c.Permit.KeyID },
			want: dborderowner.ErrDenied},
		{name: "protected credential path", reserved: []string{profile.Publication.SeedFile}, want: dborderowner.ErrInvalid},
		{name: "public pin disagrees with the secret", change: func(c *assignmentDatabaseEffectSigning) {
			foreign := key("foreign")
			c.Publication.PublicKeyFile = foreign.PublicKeyFile
		}, want: dborderowner.ErrDenied},
		{name: "same key in distinct files", change: func(c *assignmentDatabaseEffectSigning) {
			pin, err := os.ReadFile(c.Permit.PublicKeyFile)
			if err != nil {
				t.Fatal(err)
			}
			c.Publication.PublicKeyFile = writeFile(t, dir, "publication-copy.pub", pin, 0600)
		}, want: dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := profile
			if tc.change != nil {
				tc.change(&cfg)
			}
			owner := dborderbridge.NativeOwnerConfig{Proof: dborderbridge.NativeProofAuthorities{Keys: pins}}
			err := cfg.bind(&owner, tc.reserved...)
			if !errors.Is(err, tc.want) {
				t.Fatalf("bind returned %v, want %v", err, tc.want)
			}
			if len(pins) != 1 {
				t.Fatal("effect signers mutated the installed caller's verifying pins")
			}
			if err != nil {
				if owner.EffectSigning != nil || len(owner.Proof.Keys) != 1 {
					t.Fatal("a failed bind installed partial signing material")
				}
				return
			}
			if owner.EffectSigning == nil || len(owner.Proof.Keys) != 5 ||
				!public.Equal(owner.Proof.Keys[dborderproof.AdmissionRole].PublicKey) ||
				owner.EffectSigning.Permit.KeyID != profile.Permit.KeyID || owner.EffectSigning.Outcome.KeyID != profile.Outcome.KeyID ||
				owner.EffectSigning.Resources.KeyID != profile.Resources.KeyID || owner.EffectSigning.Publication.KeyID != profile.Publication.KeyID {
				t.Fatal("did not load four separate effect roles and retain the admission pin")
			}
		})
	}
}
