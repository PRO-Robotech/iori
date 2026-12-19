// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"maps"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// Each role has its own projected private key and independently enrolled
// public pin. Admission and Close are enrolled separately as verifier roles.
type assignmentDatabaseEffectSigning struct {
	Permit      assignmentDatabaseEffectSigningRole `json:"permit"`
	Outcome     assignmentDatabaseEffectSigningRole `json:"outcome"`
	Resources   assignmentDatabaseEffectSigningRole `json:"resources"`
	Publication assignmentDatabaseEffectSigningRole `json:"publication"`
}

type assignmentDatabaseEffectSigningRole struct {
	Issuer        string `json:"issuer"`
	KeyID         string `json:"keyId"`
	SeedFile      string `json:"seedFile"`
	PublicKeyFile string `json:"publicKeyFile"`
}

// bind attaches only role keys. The native owner's WAL fence, authenticated
// target, guard and observers supply the checks when the owner is opened.
func (cfg assignmentDatabaseEffectSigning) bind(owner *dborderbridge.NativeOwnerConfig, reservedPaths ...string) error {
	if owner == nil || owner.EffectSigning != nil {
		return dborderowner.ErrInvalid
	}
	keys := maps.Clone(owner.Proof.Keys)
	if keys == nil {
		keys = make(map[dborderproof.Role]dborderproof.VerificationKey)
	}
	signing := new(dborderbridge.NativeEffectSigningConfig)
	roles := [...]struct {
		role dborderproof.Role
		file assignmentDatabaseEffectSigningRole
		key  *dborderproof.SigningKey
	}{
		{dborderproof.PermitRole, cfg.Permit, &signing.Permit},
		{dborderproof.OutcomeRole, cfg.Outcome, &signing.Outcome},
		{dborderproof.ResourcesRole, cfg.Resources, &signing.Resources},
		{dborderproof.PublicationRole, cfg.Publication, &signing.Publication},
	}
	keep := false
	defer func() {
		if !keep {
			for _, entry := range roles {
				clear(entry.key.PrivateKey)
			}
		}
	}()
	usedPaths := slices.Clone(reservedPaths)
	for _, entry := range roles {
		role, files := entry.role, entry.file
		if !jwsv1.ValidID(files.Issuer) || !jwsv1.ValidID(files.KeyID) ||
			!validMaterialPath(files.SeedFile) || !validMaterialPath(files.PublicKeyFile) || files.SeedFile == files.PublicKeyFile ||
			slices.Contains(usedPaths, files.SeedFile) || slices.Contains(usedPaths, files.PublicKeyFile) {
			return dborderowner.ErrInvalid
		}
		usedPaths = append(usedPaths, files.SeedFile, files.PublicKeyFile)
		public, err := loadD5LeasePublicKey(files.PublicKeyFile)
		if err != nil {
			return dborderowner.ErrUnavailable
		}
		for other, pinned := range keys {
			sameID := pinned.Issuer == files.Issuer && pinned.KeyID == files.KeyID
			sameKey := public.Equal(pinned.PublicKey)
			if other == role && sameID && sameKey {
				continue
			}
			if other == role || sameID || sameKey {
				return dborderowner.ErrDenied
			}
		}
		private, err := loadEd25519SigningKey(files.SeedFile, true)
		if err != nil {
			return dborderowner.ErrUnavailable
		}
		*entry.key = dborderproof.SigningKey{Issuer: files.Issuer, KeyID: files.KeyID, PrivateKey: private}
		if !public.Equal(private.Public().(ed25519.PublicKey)) {
			return dborderowner.ErrDenied
		}
		keys[role] = dborderproof.VerificationKey{Issuer: files.Issuer, KeyID: files.KeyID, PublicKey: public}
	}
	owner.Proof.Keys, owner.EffectSigning = keys, signing
	keep = true
	return nil
}
