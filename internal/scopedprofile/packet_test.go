// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprofile

import (
	"bytes"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestProfileResultDigestBindsPhysicalIdentityAndDecision(t *testing.T) {
	result := Result{Identity: Identity{
		ClusterID: "cluster-a", AccountID: "account-a", ApplicationID: "iap-0123456789abcdefg",
		NamespaceUID: "31234567-89ab-4def-8123-0123456789ab", ServiceAccountUID: "41234567-89ab-4def-8123-0123456789ab",
	}, MeasuredAt: time.Date(2026, 12, 9, 10, 0, 0, 1, time.UTC), Matches: true}
	want, err := result.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*Result)
	}{
		{"cluster", func(r *Result) { r.Identity.ClusterID = "cluster-b" }},
		{"account", func(r *Result) { r.Identity.AccountID = "account-b" }},
		{"application", func(r *Result) { r.Identity.ApplicationID = "iap-1123456789abcdefg" }},
		{"namespace UID", func(r *Result) { r.Identity.NamespaceUID = r.Identity.ServiceAccountUID }},
		{"ServiceAccount UID", func(r *Result) { r.Identity.ServiceAccountUID = r.Identity.NamespaceUID }},
		{"measurement time", func(r *Result) { r.MeasuredAt = r.MeasuredAt.Add(time.Nanosecond) }},
		{"decision", func(r *Result) { r.Matches = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutated := result
			test.edit(&mutated)
			if digest, err := mutated.Digest(); err != nil || digest == want {
				t.Fatalf("mutated physical result has digest %q, err=%v", digest, err)
			}
		})
	}
}

func TestProfileRequestRejectsAdditionalCredentialField(t *testing.T) {
	var parsed request
	payload, err := encodePacket(request{Version: packetVersion})
	if err != nil || !jwsv1.DecodeCanonical(payload, &parsed) {
		t.Fatalf("unexpected packet encoding: %v", err)
	}
	withBearer := bytes.Replace(payload, []byte(`{"closing_effect":`), []byte(`{"bearer":"unexpected","closing_effect":`), 1)
	if jwsv1.DecodeCanonical(withBearer, &parsed) {
		t.Fatal("Profile request accepted an unrecognized credential field")
	}
}
