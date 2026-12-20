// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestInstalledNativeJobProofPinRequiresExactScope(t *testing.T) {
	const source = `{"installationId":"iori-mvp","platform":{"placement":{"initialWorkload":{"jobTargetId":"native-jobs"}}},
	  "runtime":{"assignmentProof":{"audience":"iori-assignment","keys":[{"issuer":"iori-job-owner","keyId":"v1",
	  "publicKey":"@iori-public:job-owner.ed25519","scopes":[{"kind":"jobs","targetId":"native-jobs","mechanism":"fenced_at_owner"}]}]}}}`
	values := publicPinFixture(11)
	values[publicPinJobOwner] = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("j", 32)))
	load := func(raw string) (Config, error) {
		t.Helper()
		var cfg Config
		if err := decodeStrictJSON([]byte(raw), &cfg, "native Job signing configuration"); err != nil {
			t.Fatal(err)
		}
		err := cfg.installedPublicReferences().resolveWithLoader([]byte(raw), func() (map[string]string, error) { return values, nil })
		return cfg, err
	}
	got, err := load(source)
	if err != nil || got.Runtime.AssignmentProof.Keys[0].PublicKey != values[publicPinJobOwner] ||
		!got.Runtime.AssignmentProof.hasDedicatedJobProof("native-jobs") {
		t.Fatal("API could not resolve the installed dedicated Job proof")
	}
	for _, wrong := range []string{
		strings.Replace(source, `"jobTargetId":"native-jobs"`, `"jobTargetId":"other"`, 1),
		strings.Replace(source, `"kind":"jobs"`, `"kind":"workloads"`, 1),
		strings.Replace(source, `"issuer":"iori-job-owner"`, `"issuer":"iori-workload-owner"`, 1),
	} {
		if _, err := load(wrong); !errors.Is(err, errInstalledPublicPins) {
			t.Fatal("unspecified Job proof scope reached the installation's public pin")
		}
	}
	values[publicPinJobOwner] = values[publicPinWorkloadOwner]
	if _, err := load(source); !errors.Is(err, errInstalledPublicPins) {
		t.Fatal("an existing workload signing key could also authorize Job")
	}
}
