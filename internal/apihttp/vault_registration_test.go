// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"net/http"
	"testing"
)

func TestVaultRegistrationRoutesUseAnExactMetadataInput(t *testing.T) {
	for _, sample := range []struct {
		collection, item, service string
	}{
		{"configs", "icf-00000000000000001", "ConfigService"},
		{"secrets", "ise-00000000000000001", "SecretService"},
	} {
		t.Run(sample.collection, func(t *testing.T) {
			path := "/iori/v1/" + sample.collection + "/" + sample.item + ":confirmRegistration"
			shape, rpc, ok := vaultRoute(http.MethodPost, path)
			if !ok || shape == nil || rpc != "/kacho.cloud.iori.v1."+sample.service+"/ConfirmRegistration" {
				t.Fatalf("no metadata confirmation route for %s", sample.collection)
			}
			if shape.Fields().Len() != 2 || shape.Fields().ByName("create_operation_id") == nil ||
				shape.Fields().ByName("kaname_source_version") == nil {
				t.Fatal("unexpected Vault native confirmation input")
			}
			for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
				if _, _, allowed := vaultRoute(method, path); allowed {
					t.Fatalf("accepted %s for confirmation", method)
				}
			}
		})
	}
}
