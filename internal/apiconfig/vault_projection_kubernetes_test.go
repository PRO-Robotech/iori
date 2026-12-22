//go:build linux || darwin

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "testing"

func projectionReadbackV3Fixture(mode string) (vaultProjectionOwnerConfig, openBaoProjectionReadback) {
	cfg, r := projectionReadbackFixture(mode)
	cfg.Vault.OpenBaoCertificateAuth = nil
	cfg.Vault.OpenBaoReadbackSubjects = []string{}
	clear(r.Subjects)
	r.Version = 3
	r.AuthMount = "k8s-kind"
	for role, sa := range map[string]string{"proof": "iori-api", "reconcile": "iori-vault-projection-reconcile"} {
		binding := func(purpose string) openBaoProjectionReadbackRole {
			name := "iori-projection-" + role + "-" + purpose
			return openBaoProjectionReadbackRole{Role: name, Policy: name, Namespace: "prt-iori", ServiceAccount: sa, Audience: "vault://prt-iori/" + name}
		}
		r.Workloads[role] = openBaoProjectionReadbackWorkload{Metadata: binding("metadata"), ProfileRead: binding("profile")}
	}
	base := "/run/iori/vault-projection-" + mode + "/"
	cfg.Vault.OpenBaoKubernetesAuth = &projectionKubernetesAuth{MetadataTokenFile: base + "metadata.jwt", ProfileTokenFile: base + "profile.jwt"}
	return cfg, r
}

func TestProjectionKubernetesBoundProfile(t *testing.T) {
	for _, mode := range []string{"proof", "reconcile"} {
		cfg, r := projectionReadbackV3Fixture(mode)
		writeProjectionReadback(t, &cfg, r)
		if err := cfg.loadOpenBaoReadback(); err != nil {
			t.Fatal(err)
		}
		auth := cfg.Vault.OpenBaoKubernetesAuth.resolved
		if auth == nil || auth.Metadata.Role != "iori-projection-"+mode+"-metadata" || auth.Metadata.TokenFile == auth.ProfileRead.TokenFile {
			t.Fatal("role or file mismatch")
		}
		for _, field := range []string{"namespace", "audience", "serviceAccount", "purpose", "credential", "version", "path"} {
			bad, profile := projectionReadbackV3Fixture(mode)
			pair := profile.Workloads[mode]
			switch field {
			case "namespace":
				pair.ProfileRead.Namespace = "default"
			case "audience":
				pair.ProfileRead.Audience = pair.Metadata.Audience
			case "serviceAccount":
				pair.Metadata.ServiceAccount = "iori-controller"
			case "purpose":
				pair.Metadata = pair.ProfileRead
			case "credential":
				pair.Metadata.EntityID = "stale-cert"
			case "version":
				profile.Version = 2
			case "path":
				bad.Vault.OpenBaoKubernetesAuth.MetadataTokenFile = bad.Vault.OpenBaoKubernetesAuth.ProfileTokenFile
			}
			profile.Workloads[mode] = pair
			writeProjectionReadback(t, &bad, profile)
			if bad.loadOpenBaoReadback() == nil {
				t.Fatalf("accepted %s %s substitution", mode, field)
			}
		}
	}
}
