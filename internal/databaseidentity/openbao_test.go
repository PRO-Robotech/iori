// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package databaseidentity

import (
	"strings"
	"testing"
)

func TestEnvironmentOpenBaoNamespaceAndEnrollment(t *testing.T) {
	const app, env = "iap-00000000000000001", "ien-00000000000000001"
	expected := OpenBaoNamespace("install", "account", "project", app, env)
	if !strings.HasPrefix(expected, "iori-databases/iori-db-") || strings.Count(expected, "/") != 1 {
		t.Fatalf("namespace %q", expected)
	}
	for _, other := range []string{OpenBaoNamespace("other", "account", "project", app, env),
		OpenBaoNamespace("install", "other", "project", app, env), OpenBaoNamespace("install", "account", "other", app, env),
		OpenBaoNamespace("install", "account", "project", "iap-00000000000000002", env),
		OpenBaoNamespace("install", "account", "project", app, "ien-00000000000000002")} {
		if other == expected || other == "" {
			t.Fatal("different parent chains selected the same store")
		}
	}
	if OpenBaoNamespace("install", "account", "project", app, "other/env") != "" {
		t.Fatal("invalid scope named a store")
	}
	pin := OpenBaoEnrollment{Generation: "b7cf6d65-7252-47b0-923f-a452ef830316", NamespaceID: "testns", MountAccessor: "kv_abcdef01"}
	if !pin.Valid() {
		t.Fatal("valid native enrollment rejected")
	}
	for _, other := range []OpenBaoEnrollment{{}, {Generation: pin.Generation, NamespaceID: "root", MountAccessor: pin.MountAccessor},
		{Generation: pin.Generation, NamespaceID: "other/ns", MountAccessor: pin.MountAccessor},
		{Generation: pin.Generation, NamespaceID: pin.NamespaceID, MountAccessor: "auth_cert_1234"},
		{Generation: pin.Generation, NamespaceID: pin.NamespaceID, MountAccessor: "kv_"}} {
		if other.Valid() {
			t.Fatalf("invalid physical enrollment accepted: %#v", other)
		}
	}
}
