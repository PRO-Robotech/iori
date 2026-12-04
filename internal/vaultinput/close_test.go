// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultinput

import (
	"bytes"
	"errors"
	"testing"
)

func TestCloseFingerprintBindsExactRequestAndRetainedKey(t *testing.T) {
	secrets := map[string][]byte{"old": bytes.Repeat([]byte{'a'}, 32), "new": bytes.Repeat([]byte{'b'}, 32)}
	old, err := NewKeyRing("old", secrets)
	if err != nil {
		t.Fatal(err)
	}
	current, err := NewKeyRing("new", secrets)
	if err != nil {
		t.Fatal(err)
	}
	input := CloseInput{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001", IntentID: "ior00000000000000001", Reason: "incident_stop", TicketID: "INC-103"}

	saved, err := old.CloseDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := current.CloseDigest(input)
	if err != nil || rotated.KeyID != "new" || rotated.MAC == saved.MAC {
		t.Fatalf("new attempts did not select the current key: %v", err)
	}
	mac, err := current.CloseMAC(input, saved.RuleVersion, saved.KeyID)
	if err != nil || mac != saved.MAC {
		t.Fatalf("retained close fingerprint was not reproduced: %v", err)
	}

	for name, change := range map[string]func(*CloseInput){
		"account":     func(in *CloseInput) { in.AccountID = "account-b" },
		"project":     func(in *CloseInput) { in.ProjectID = "project-b" },
		"application": func(in *CloseInput) { in.ApplicationID = "iap-00000000000000002" },
		"environment": func(in *CloseInput) { in.EnvironmentID = "ien-00000000000000002" },
		"intent":      func(in *CloseInput) { in.IntentID = "ior00000000000000002" },
		"reason":      func(in *CloseInput) { in.Reason = "outcome_unverifiable" },
		"ticket":      func(in *CloseInput) { in.TicketID = "inc-103" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			change(&changed)
			mac, err := current.CloseMAC(changed, saved.RuleVersion, saved.KeyID)
			if err != nil || mac == saved.MAC {
				t.Fatalf("changed close input retained its fingerprint: %v", err)
			}
		})
	}
	if _, err := current.CloseMAC(input, saved.RuleVersion+1, saved.KeyID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown rules did not fail closed: %v", err)
	}
	if _, err := current.CloseMAC(input, saved.RuleVersion, "unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown key did not fail closed: %v", err)
	}
}
