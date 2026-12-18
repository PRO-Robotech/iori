// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestDatabaseRequestOffersUseOnlyTheInstalledDatabaseOwner(t *testing.T) {
	config := Config{DatabaseRequests: []DatabaseRequestOffer{{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001", Class: spec.DatabaseClassPostgresSmall}}}
	client := &referencemeta.DatabaseClient{}
	for _, tc := range []struct {
		name         string
		references   *ReferenceOwners
		bindings     service.BindingAuthority
		installation string
		want         bool
	}{
		{name: "legacy list provides no grant"},
		{name: "empty catalog provides no grant", references: &ReferenceOwners{InstallationID: "installed", EmptyDatabases: true}, bindings: client},
		{name: "injected reader provides no grant", references: &ReferenceOwners{InstallationID: "installed"},
			bindings: runtimeReferenceReaders{}, installation: "installed"},
		{name: "pinned database owner", references: &ReferenceOwners{InstallationID: "installed"}, bindings: client, installation: "installed", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := config
			input.ReferenceOwners = tc.references
			rules := specRules(input, tc.bindings)
			if (rules.OffersDatabase != nil) != tc.want || rules.DatabaseInstallationID != tc.installation {
				t.Fatal("database offers or versioning used a different installation source")
			}
		})
	}
}
