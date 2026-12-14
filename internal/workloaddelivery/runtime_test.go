// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import "testing"

func TestMaterialDigestPinsExactFiles(t *testing.T) {
	config, kaname, vault, key := []byte("config\n"), []byte("kaname"), []byte("vault"), []byte("key")
	const expected = "sha256:a3665631a61ad4056dec5cd703fb13cd97ba08a5c94eb89373aa09c586102051"
	if got := MaterialDigest(config, kaname, vault, key); got != expected || !ValidMaterialDigest(got) {
		t.Fatalf("material digest = %s, want %s", got, expected)
	}
	if MaterialDigest(config, vault, kaname, key) == expected ||
		MaterialDigest([]byte("config"), kaname, vault, key) == expected ||
		MaterialDigest([]byte("config\nk"), []byte("aname"), vault, key) == expected {
		t.Fatal("changed, reordered or reframed material has the approved digest")
	}
}
