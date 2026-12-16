//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "testing"

func TestWorkloadEnrollmentUsesTheConfirmedRegistrationClient(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, _ := writeTLSFiles(t, dir)
	const id = "oic-0123456789abcdefg"
	projected := writeFile(t, dir, "oauth-client-id", []byte(id), 0600)
	receipt := writeFile(t, dir, "oauth-client-receipt", []byte(id), 0600)
	config := workloadEnrollmentConfig{ClusterID: "kind-iori", VaultAudience: "https://openbao.example/workload",
		KanameRESTOrigin: "https://kaname.example:9098", KanameRESTCAFile: ca}
	login := &CLILoginConfig{Registration: &CLILoginProfile{Kaname: PortalKaname{ClientIDFile: projected, EnrollmentReceipt: receipt}}}
	loaded, err := config.load(login)
	if err != nil || loaded.RegistrationClientID != id || loaded.KanameRESTOrigin != config.KanameRESTOrigin {
		t.Fatalf("confirmed registration projection was not selected: %+v, %v", loaded, err)
	}
	login.Registration.Kaname.ClientIDFile = writeFile(t, dir, "wrong-client-id", []byte("oic-1123456789abcdefg"), 0600)
	if _, err := config.load(login); err == nil {
		t.Fatal("registration projection without matching receipt was accepted")
	}
	if _, err := config.load(nil); err == nil {
		t.Fatal("enrollment without its registration login profile was accepted")
	}
}
