// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultinput_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const (
	environmentID = "ien-0123456789abcdefg"
	secretID      = "ise-0123456789abcdefg"
	configID      = "icf-0123456789abcdefg"
)

func TestDigestCanonicalVectorAndRotation(t *testing.T) {
	keys := map[string][]byte{"previous": bytes.Repeat([]byte{7}, 32)}
	previous, err := vaultinput.NewKeyRing("previous", keys)
	if err != nil {
		t.Fatal(err)
	}
	input := vaultinput.Input{
		Kind: "config", Operation: "update", TargetID: configID, ExpectedVersion: math.MaxInt64,
		Values: map[string]string{"b": "<>&", "a": "x\x00"},
	}
	saved, err := previous.Digest(input)
	if err != nil {
		t.Fatal(err)
	}
	const want = "fe36b8f26a88126634fa95ed75a9a35663e4b5b7bd1c6becdd3b5f098e2deae6"
	if saved.KeyID != "previous" || saved.RuleVersion != 1 || !slices.Equal(saved.Keys, []string{"a", "b"}) ||
		hex.EncodeToString(saved.MAC[:]) != want {
		t.Fatal("digest did not match the RFC 8785 and HMAC-SHA256 vector")
	}
	keys["active"] = bytes.Repeat([]byte{8}, 32)
	rotated, err := vaultinput.NewKeyRing("active", keys)
	if err != nil {
		t.Fatal(err)
	}
	keys["previous"][0]++
	delete(keys, "active")
	input.Values = map[string]string{"a": "x\x00", "b": "<>&"}
	if match, err := rotated.Matches(input, saved); err != nil || !match {
		t.Fatalf("historical key did not verify the original input: %v", err)
	}
	active, err := rotated.Digest(input)
	if err != nil || active.KeyID != "active" || active.MAC == saved.MAC {
		t.Fatalf("new fingerprint was not bound to the active key: %v", err)
	}
	for _, mutate := range []func(*vaultinput.Digest){
		func(saved *vaultinput.Digest) { saved.KeyID = "retired" },
		func(saved *vaultinput.Digest) { saved.RuleVersion++ },
	} {
		altered := saved
		mutate(&altered)
		if match, err := rotated.Matches(input, altered); !errors.Is(err, vaultinput.ErrUnavailable) || match {
			t.Fatalf("missing replay configuration did not fail closed: %v", err)
		}
	}
}

func TestDigestBindsInputSemantics(t *testing.T) {
	ring := keyRing(t)
	input := vaultinput.Input{
		Kind: "secret", Operation: "update", TargetID: secretID, ExpectedVersion: math.MaxInt64,
		Values: map[string]string{"a": "é \n"},
	}
	saved, err := ring.Digest(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*vaultinput.Input)
	}{
		{"target", func(in *vaultinput.Input) { in.TargetID = "ise-1123456789abcdefg" }},
		{"kind", func(in *vaultinput.Input) { in.Kind, in.TargetID = "config", configID }},
		{"operation", func(in *vaultinput.Input) { in.Operation, in.Values = "delete", nil }},
		{"int64 precision", func(in *vaultinput.Input) { in.ExpectedVersion-- }},
		{"key", func(in *vaultinput.Input) { in.Values = map[string]string{"b": "é \n"} }},
		{"unicode", func(in *vaultinput.Input) { in.Values = map[string]string{"a": "e\u0301 \n"} }},
		{"whitespace", func(in *vaultinput.Input) { in.Values = map[string]string{"a": "é\n"} }},
		{"empty string", func(in *vaultinput.Input) { in.Values = map[string]string{"a": ""} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := input
			tc.mutate(&changed)
			if match, err := ring.Matches(changed, saved); err != nil || match {
				t.Fatalf("changed input did not differ from the original: %v", err)
			}
		})
	}

	in := vaultinput.Input{
		Kind: "secret", Operation: "create", TargetID: environmentID, Values: map[string]string{"k": ""},
	}
	unnamed, err := ring.Digest(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Name = secretID
	if match, err := ring.Matches(in, unnamed); err != nil || match {
		t.Fatalf("explicit and generated name intentions were treated as equal: %v", err)
	}
	in = vaultinput.Input{Kind: "secret", Operation: "delete", TargetID: secretID, ExpectedVersion: 1}
	deleted, err := ring.Digest(in)
	if err != nil || len(deleted.Keys) != 0 {
		t.Fatalf("marker-only deletion did not produce an empty key set: %v", err)
	}
	in.Values = map[string]string{}
	if match, err := ring.Matches(in, deleted); err != nil || !match {
		t.Fatalf("empty and absent deletion values differed: %v", err)
	}
}

func TestDigestRejectsInvalidInputWithoutEcho(t *testing.T) {
	ring := keyRing(t)
	const sensitive = "test-private-value"
	for _, tc := range []struct {
		name   string
		field  string
		mutate func(*vaultinput.Input)
	}{
		{"wrong environment", "/environmentId", func(in *vaultinput.Input) { in.TargetID = secretID }},
		{"bad name", "/name", func(in *vaultinput.Input) { in.Name = sensitive + "_" }},
		{"missing values", "/values", func(in *vaultinput.Input) { in.Values = nil }},
		{"empty values", "/values", func(in *vaultinput.Input) { in.Values = map[string]string{} }},
		{"operation marker", "/values", func(in *vaultinput.Input) {
			in.Values["_iori_operation_"+sensitive] = sensitive
		}},
		{"reserved schema prefix", "/values", func(in *vaultinput.Input) { in.Values["__iori_"+sensitive] = sensitive }},
		{"invalid key", "/values", func(in *vaultinput.Input) { in.Values["/"+sensitive] = sensitive }},
		{"invalid UTF-8", "/values", func(in *vaultinput.Input) { in.Values["key"] += "\xff" }},
		{"oversized document", "/values", func(in *vaultinput.Input) { in.Values["key"] = strings.Repeat("x", 256<<10) }},
		{"wrong item", "/secretId", func(in *vaultinput.Input) { in.Operation, in.TargetID = "update", configID }},
		{"missing version", "/expectedVersion", func(in *vaultinput.Input) {
			in.Operation, in.TargetID = "update", secretID
		}},
		{"delete with values", "/values", func(in *vaultinput.Input) {
			in.Operation, in.TargetID, in.ExpectedVersion = "delete", secretID, 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := vaultinput.Input{
				Kind: "secret", Operation: "create", TargetID: environmentID, Values: map[string]string{"key": sensitive},
			}
			tc.mutate(&input)
			got, err := ring.Digest(input)
			var violation *vaultinput.Violation
			if !errors.As(err, &violation) || violation.Field != tc.field {
				t.Fatalf("invalid input did not identify %s", tc.field)
			}
			if strings.Contains(violation.Error(), sensitive) || strings.Contains(violation.Description, sensitive) ||
				got.KeyID != "" || len(got.Keys) != 0 {
				t.Fatal("rejected input returned private input or fingerprint data")
			}
		})
	}
}

func keyRing(t *testing.T) *vaultinput.KeyRing {
	t.Helper()
	ring, err := vaultinput.NewKeyRing("active", map[string][]byte{"active": bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return ring
}
