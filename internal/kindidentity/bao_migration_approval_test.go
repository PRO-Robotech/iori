// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func TestMigrationApprovalSigningEnrollment(t *testing.T) {
	for _, profile := range []kindPKIProfile{baseKindPKIProfile, databaseKindPKIProfile, fullKindPKIProfile} {
		for _, jobs := range []bool{false, true} {
			enabled := slices.ContainsFunc(profile.installationRoles(jobs), func(p kindPKIRole) bool { return p.name == migrationApprovalSigner })
			if enabled != (jobs && profile == databaseKindPKIProfile) {
				t.Fatal("unexpected migration issuer role")
			}
		}
	}
	names := slices.Concat(ioriBaseCertificateRoles[:], ioriDatabaseAdditionalCertificateRoles[:], []string{migrationApprovalSigner})
	slices.Sort(names)
	inventory := certificatePublicationInventorySpec{Version: 1, Profile: ioriDatabaseCertificateProfile,
		RolesSHA256: digest([]byte(strings.Join(names, "\n"))), QualificationCapture: true,
		Certificates: map[string]certificatePublicationTarget{}}
	for _, name := range names {
		inventory.Certificates[name] = certificatePublicationTarget{Name: "tls-" + name, Secret: "tls-" + name}
	}
	group := certificatePublicationGroup{namespace: "prt-iori", release: "iori"}
	roles, err := enrolledCertificatePublicationRoles(group, inventory, databaseKindPKIProfile, true)
	if err != nil || len(roles) != len(names) {
		t.Fatalf("incomplete migration roster: %v", err)
	}
	pins := map[string]string{}
	for _, r := range roles {
		if r.proofCertificate || r.d5Pin {
			continue
		}
		if r.ed25519 {
			key, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			pins[r.name+".ed25519"] = base64.RawURLEncoding.EncodeToString(key)
		} else if r.authority == "proxy-client" {
			pins[r.name+".spki.sha256"] = digest([]byte(r.name))
		}
	}
	if !validIoriPins(pins) {
		t.Fatal("invalid enrolled public pin set")
	}
	pins[migrationApprovalSigner+".ed25519"] = pins["api-route-proof.ed25519"]
	if validIoriPins(pins) {
		t.Fatal("reused route key for migration approval")
	}
	if _, err := enrolledCertificatePublicationRoles(group, inventory, databaseKindPKIProfile, false); err == nil {
		t.Fatal("signed migration without native Jobs")
	}
	if _, err := enrolledCertificatePublicationRoles(group, inventory, baseKindPKIProfile, true); err == nil {
		t.Fatal("migration through base profile")
	}
	inventory.QualificationCapture = false
	if _, err := enrolledCertificatePublicationRoles(group, inventory, databaseKindPKIProfile, true); err == nil {
		t.Fatal("migration without qualification")
	}
	inventory.QualificationCapture = true
	delete(inventory.Certificates, migrationApprovalSigner)
	if _, err := enrolledCertificatePublicationRoles(group, inventory, databaseKindPKIProfile, true); err == nil {
		t.Fatal("accepted missing API signer")
	}
}
