//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestEnrolledControllerProfilesBindOneReceiptToRuntimeAdmission(t *testing.T) {
	receipt := kubeobserve.ControllerEnrollmentReceipt{
		Version: 1, InstallationID: "installation",
		KeyExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Second),
		SPKISHA256:   strings.Repeat("a", 64),
		Profile: kanameauthority.ControllerCredentialProfile{
			Issuer: "https://kaname.example", Audience: "https://iori-private.example",
			ServiceAccountID: "sva0123456789abcdefg", AccountID: "acc0123456789abcdefg",
			PeerURI: "spiffe://iori.example/ns/prt-iori/sa/controller", ClientID: "soc0123456789abcdefg",
		},
	}
	file := filepath.Join(protectedFixtureDir(t), "controller-enrollment.json")
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := receipt.Profile
	reader, clients, err := loadEnrolledControllerProfiles(receipt.InstallationID, profile.Issuer, profile.Audience, []string{file})
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := reader.ReadControllerProfile(t.Context(), profile.PeerURI)
	if err != nil || !found || got.ClientID != profile.ClientID || got.AccountID != profile.AccountID ||
		!got.DiscoverAssignedProjects || got.SubjectID != profile.SubjectID() || clients[profile.ClientID] != profile.ServiceAccountID {
		t.Fatalf("runtime and Kaname admissions did not share the same receipt: %v", err)
	}
	for _, mismatched := range []struct {
		installation, issuer, audience string
		files                          []string
	}{
		{"different-installation", profile.Issuer, profile.Audience, []string{file}},
		{receipt.InstallationID, "https://foreign-kaname.example", profile.Audience, []string{file}},
		{receipt.InstallationID, profile.Issuer, "https://iori-public.example", []string{file}},
		{receipt.InstallationID, profile.Issuer, profile.Audience, []string{file, file}},
		{receipt.InstallationID, profile.Issuer, profile.Audience, nil},
	} {
		if _, _, err := loadEnrolledControllerProfiles(mismatched.installation, mismatched.issuer, mismatched.audience, mismatched.files); err == nil {
			t.Fatal("foreign, duplicate or missing enrollment accepted")
		}
	}
	receipt.KeyExpiresAt = time.Now().UTC().Add(-time.Second)
	expired, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, expired, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, _, err = loadEnrolledControllerProfiles(receipt.InstallationID, profile.Issuer, profile.Audience, []string{file})
	if err != nil {
		t.Fatalf("expired controller enrollment blocked API startup: %v", err)
	}
	if _, found, err := reader.ReadControllerProfile(t.Context(), profile.PeerURI); err != nil || found {
		t.Fatal("expired controller enrollment was accepted")
	}
}
