// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestOpenBaoAuthorizationServerSPKI(t *testing.T) {
	fixture := newProjectionReadbackFixture(t)
	raw, err := fixture.verify(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenBaoAuthorizationServerSPKI(raw, platformInstallationID)
	if err != nil || hex.EncodeToString(got[:]) != fixture.server {
		t.Fatalf("cannot read authorized serving pin: %v", err)
	}
	for _, tc := range []struct{ name, profile, installation string }{
		{"empty", "", platformInstallationID},
		{"wrong installation", string(raw), "elsewhere"},
		{"missing installation", string(raw), ""},
		{"oversized", strings.Repeat(" ", OpenBaoAuthorizationProfileLimit+1), platformInstallationID},
		{"trailing whitespace", string(raw) + "\n", platformInstallationID},
		{"second object", string(raw) + "{}", platformInstallationID},
		{"unknown field", `{"unexpected":true,` + string(raw[1:]), platformInstallationID},
		{"duplicate pin", `{"serverSpkiSha256":"` + fixture.server + `",` + string(raw[1:]), platformInstallationID},
		{"duplicate nested field", strings.Replace(string(raw), `"humanTokenPolicies":{`, `"humanTokenPolicies":{"installationId":"`+platformInstallationID+`",`, 1), platformInstallationID},
		{"field spelling", strings.Replace(string(raw), `"serverSpkiSha256"`, `"serverSPKISha256"`, 1), platformInstallationID},
		{"uppercase pin", strings.Replace(string(raw), fixture.server, strings.ToUpper(fixture.server), 1), platformInstallationID},
		{"zero pin", strings.Replace(string(raw), fixture.server, strings.Repeat("0", 64), 1), platformInstallationID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pin, err := OpenBaoAuthorizationServerSPKI([]byte(tc.profile), tc.installation)
			if err == nil || pin != ([sha256.Size]byte{}) {
				t.Fatalf("invalid authorization profile returned a pin: %v", err)
			}
		})
	}
}
