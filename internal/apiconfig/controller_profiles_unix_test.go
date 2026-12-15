//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
)

const profilePeer = "spiffe://example.test/controllers/one"
const profileEntry = `{"peerUri":"` + profilePeer + `","subjectId":"service_account:service-one","clientId":"client-one","accountId":"account-one"}`
const profileFile = `{"version":1,"installationId":"cluster-one","profiles":[` + profileEntry + `]}`
const emptyProfileFile = `{"version":1,"installationId":"cluster-one","profiles":[]}`

func TestInstallationControllerProfileRequiresOneIdentity(t *testing.T) {
	installation := strings.TrimSuffix(profileEntry, "}") + `,"installationProjects":true}`
	otherPeer := strings.Replace(profileEntry, profilePeer, profilePeer+"/other", 1)
	otherInstallation := strings.Replace(installation, profilePeer, profilePeer+"/other", 1)
	for _, tc := range []struct {
		name, profiles string
		want           bool
	}{
		{"one installation identity", installation, true},
		{"installation subject alias", installation + "," + otherPeer, false},
		{"two installation identities", installation + "," + strings.Replace(otherInstallation, "service-one", "service-two", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			document := `{"version":1,"installationId":"cluster-one","profiles":[` + tc.profiles + `]}`
			path := writeFile(t, protectedFixtureDir(t), "controller-profiles.json", []byte(document), 0644)
			reader, err := LoadControllerProfiles("cluster-one", path)
			if !tc.want {
				if err == nil {
					t.Fatal("ambiguous installation identity was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			profile, found, err := reader.ReadControllerProfile(t.Context(), profilePeer)
			if err != nil || !found || !profile.InstallationProjects {
				t.Fatalf("installation controller profile = %+v, %v, %v", profile, found, err)
			}
		})
	}
}

func TestControllerProfilesReadFreshInstallation(t *testing.T) {
	dir := protectedFixtureDir(t)
	path := writeFile(t, dir, "profiles.json", []byte(profileFile), 0644)
	reader, err := LoadControllerProfiles("cluster-one", path)
	if err != nil {
		t.Fatal(err)
	}
	want := apigrpc.ControllerProfile{
		PeerURI: profilePeer, SubjectID: "service_account:service-one", ClientID: "client-one", AccountID: "account-one",
	}
	check := func(peer string, wantProfile apigrpc.ControllerProfile, wantFound bool, wantErr error) {
		t.Helper()
		profile, found, err := reader.ReadControllerProfile(t.Context(), peer)
		if profile != wantProfile || found != wantFound || !errors.Is(err, wantErr) {
			t.Fatalf("read %q: found=%v err=%v profile=%+v", peer, found, err, profile)
		}
	}
	replace := func(data string, mode os.FileMode) {
		t.Helper()
		next := writeFile(t, dir, "next.json", []byte(data), mode)
		if err := os.Rename(next, path); err != nil {
			t.Fatal(err)
		}
	}

	check(profilePeer, want, true, nil)
	check(profilePeer+"/other", apigrpc.ControllerProfile{}, false, nil)
	check(strings.Replace(profilePeer, "example.test", "EXAMPLE.test", 1), apigrpc.ControllerProfile{}, false, nil)

	replace(emptyProfileFile, 0644)
	check(profilePeer, apigrpc.ControllerProfile{}, false, nil)

	replace(strings.Replace(profileFile, "client-one", "client-two", 1), 0644)
	want.ClientID = "client-two"
	check(profilePeer, want, true, nil)

	replace(strings.Replace(profileFile, "cluster-one", "cluster-two", 1), 0644)
	check(profilePeer, apigrpc.ControllerProfile{}, false, access.ErrUnavailable)

	replace(`{"version":`, 0644)
	check(profilePeer, apigrpc.ControllerProfile{}, false, access.ErrUnavailable)

	replace(profileFile, 0600)
	if err := os.Chmod(path, 0664); err != nil {
		t.Fatal(err)
	}
	check(profilePeer, apigrpc.ControllerProfile{}, false, access.ErrUnavailable)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(profilePeer, apigrpc.ControllerProfile{}, false, access.ErrUnavailable)

	other := writeFile(t, dir, "another.json", []byte(profileFile), 0644)
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	check(profilePeer, apigrpc.ControllerProfile{}, false, access.ErrUnavailable)

	replace(emptyProfileFile, 0644)
	check(profilePeer, apigrpc.ControllerProfile{}, false, nil)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, found, err := reader.ReadControllerProfile(ctx, profilePeer); found || !errors.Is(err, access.ErrUnavailable) {
		t.Fatalf("canceled read: found=%v err=%v", found, err)
	}
}

func TestControllerProfilesStrictStartup(t *testing.T) {
	dir := protectedFixtureDir(t)
	for _, test := range []struct {
		name string
		data string
	}{
		{"second document", profileFile + "{}"},
		{"unknown property", strings.Replace(profileFile, `"profiles":`, `"private-value-marker":[],"profiles":`, 1)},
		{"case variant", strings.Replace(profileFile, `"peerUri"`, `"peerURI"`, 1)},
		{"duplicate escaped root property", strings.Replace(profileFile, `"version":1`, `"version":1,"v\u0065rsion":1`, 1)},
		{"duplicate nested property", strings.Replace(profileFile, `"accountId":"account-one"`, `"accountId":"account-one","accountId":"account-two"`, 1)},
		{"duplicate peer", strings.Replace(profileFile, profileEntry, profileEntry+","+profileEntry, 1)},
		{"version", strings.Replace(profileFile, `"version":1`, `"version":2`, 1)},
		{"noninteger version", strings.Replace(profileFile, `"version":1`, `"version":1.0`, 1)},
		{"foreign installation", strings.Replace(profileFile, "cluster-one", "cluster-two", 1)},
		{"missing profiles", `{"version":1,"installationId":"cluster-one"}`},
		{"null profiles", strings.Replace(emptyProfileFile, "[]", "null", 1)},
		{"null entry", strings.Replace(profileFile, profileEntry, "null", 1)},
		{"object profiles", strings.Replace(emptyProfileFile, "[]", "{}", 1)},
		{"relative URI", strings.Replace(profileFile, profilePeer, "/controllers/one", 1)},
		{"URI query", strings.Replace(profileFile, profilePeer, profilePeer+"?other=yes", 1)},
		{"URI fragment", strings.Replace(profileFile, profilePeer, profilePeer+"#", 1)},
		{"oversized URI", strings.Replace(profileFile, profilePeer, profilePeer+strings.Repeat("a", 2048), 1)},
		{"human subject", strings.Replace(profileFile, "service_account:service-one", "user:one", 1)},
		{"empty client", strings.Replace(profileFile, "client-one", "", 1)},
		{"invalid account", strings.Replace(profileFile, "account-one", "private-value-marker with space", 1)},
		{"oversized file", profileFile + strings.Repeat(" ", maxControllerProfilesFileSize)},
		{"invalid UTF-8", profileFile + "\xff"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeFile(t, dir, "profiles.json", []byte(test.data), 0644)
			reader, err := LoadControllerProfiles("cluster-one", path)
			if reader != nil || err == nil || strings.Contains(err.Error(), "private-value-marker") {
				t.Fatalf("unexpected startup result: %v", err)
			}
		})
	}

	path := writeFile(t, dir, "profiles.json", []byte(profileFile), 0644)
	for _, invalid := range []struct{ installation, path string }{
		{"cluster-one", "relative.json"},
		{"cluster-one", dir + "/../" + filepath.Base(dir) + "/profiles.json"},
		{"cluster-one", filepath.Join(dir, "missing.json")},
		{"", path},
	} {
		if reader, err := LoadControllerProfiles(invalid.installation, invalid.path); err == nil || reader != nil {
			t.Errorf("invalid constructor arguments accepted: %+v", invalid)
		}
	}
}

func TestControllerProfilesFollowProjectedGeneration(t *testing.T) {
	const file = "profiles.json"
	mount := protectedFixtureDir(t)
	for _, generation := range []struct{ name, contents string }{
		{testGeneration, profileFile},
		{"..2026_12_04_04_05_07.139125793", emptyProfileFile},
	} {
		dir := filepath.Join(mount, generation.name)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, file, []byte(generation.contents), 0644)
	}
	path := filepath.Join(mount, file)
	data := filepath.Join(mount, "..data")
	link(t, "..data/"+file, path)
	link(t, testGeneration, data)
	reader, err := LoadControllerProfiles("cluster-one", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := reader.ReadControllerProfile(t.Context(), profilePeer); !found || err != nil {
		t.Fatalf("initial projected profile not loaded: found=%v err=%v", found, err)
	}
	next := filepath.Join(mount, "..data_tmp")
	link(t, "..2026_12_04_04_05_07.139125793", next)
	if err := os.Rename(next, data); err != nil {
		t.Fatal(err)
	}
	if _, found, err := reader.ReadControllerProfile(t.Context(), profilePeer); found || err != nil {
		t.Fatalf("revoked projected profile remained in use: found=%v err=%v", found, err)
	}
}

func TestControllerProfilesEntryLimit(t *testing.T) {
	entries := make([]string, maxControllerProfiles+1)
	for i := range entries {
		entries[i] = strings.Replace(profileEntry, profilePeer, fmt.Sprintf("%s/%d", profilePeer, i), 1)
	}
	dir := protectedFixtureDir(t)
	withEntries := func(count int) string {
		return strings.Replace(emptyProfileFile, "[]", "["+strings.Join(entries[:count], ",")+"]", 1)
	}
	path := writeFile(t, dir, "profiles.json", []byte(withEntries(maxControllerProfiles)), 0644)
	if _, err := LoadControllerProfiles("cluster-one", path); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "profiles.json", []byte(withEntries(maxControllerProfiles+1)), 0644)
	if _, err := LoadControllerProfiles("cluster-one", path); err == nil {
		t.Fatal("oversized installation profile count accepted")
	}
}
