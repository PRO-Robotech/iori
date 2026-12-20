// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import "testing"

func TestDatabaseNetworkLabelBindsApplicationLifetimeAndRevision(t *testing.T) {
	scope := deliveryFixture().Scope
	label, err := scope.DatabaseNetworkLabelValue()
	if err != nil || !ValidDatabaseNetworkLabelValue(label) {
		t.Fatal("invalid network label for sealed workload")
	}
	otherVault := scope
	otherVault.VaultNamespace = "renewed-vault-namespace"
	if got, err := otherVault.DatabaseNetworkLabelValue(); err != nil || got != label {
		t.Fatal("Vault metadata changed the Kubernetes source identity")
	}
	for _, edit := range []func(*Scope){
		func(s *Scope) { s.ApplicationID = "iap-1123456789abcdefg" },
		func(s *Scope) { s.EnvironmentID = "ien-1123456789abcdefg" },
		func(s *Scope) { s.NamespaceUID = "a9dd1498-42d5-4fb7-9db5-c6cb2e5f025a" },
		func(s *Scope) { s.ServiceAccountUID = "a9dd1498-42d5-4fb7-9db5-c6cb2e5f025b" },
		func(s *Scope) { s.AssignmentGeneration = "4" },
		func(s *Scope) { s.Revision = "6" },
	} {
		changed := scope
		edit(&changed)
		if got, err := changed.DatabaseNetworkLabelValue(); err != nil || got == label {
			t.Fatalf("different application identity or revision reused the network label: %v", err)
		}
	}
}
