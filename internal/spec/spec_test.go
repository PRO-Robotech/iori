// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"bytes"
	"errors"
	"maps"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const testImage = "registry.example/repo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func testWeb(id string, route *ioriv1.ExternalRef) *ioriv1.ComponentSpec {
	return &ioriv1.ComponentSpec{
		ComponentId:    id,
		Kind:           "web",
		Image:          testImage,
		ContainerPort:  proto.Int32(8080),
		ReadinessProbe: &ioriv1.Probe{Path: "/healthz", Port: 8080},
		Route:          route,
	}
}

func TestNameFormForComponentAndDatabaseIDs(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"7", true},
		{"a--z", true},
		{"a" + strings.Repeat("-", 61) + "9", true},
		{"a" + strings.Repeat("-", 62) + "9", false},
		{"", false},
		{"-edge", false},
		{"edge-", false},
		{"in_side", false},
		{"Upper", false},
		{"aéz", false},
		{"a\nz", false},
	} {
		if got := ValidComponentID(tc.id); got != tc.want {
			t.Errorf("component ID %q = %v, want %v", tc.id, got, tc.want)
		}
		request := &ioriv1.DatabaseRequest{Id: tc.id, Class: DatabaseClassPostgresSmall}
		if err := normalizeDatabaseRequests([]*ioriv1.DatabaseRequest{request}); (err == nil) != tc.want {
			t.Errorf("database request ID %q: %v, want valid=%v", tc.id, err, tc.want)
		}
	}
}

func TestNormalizeV1LegacyCompatibility(t *testing.T) {
	web := testWeb("web", nil)
	web.Args = &ioriv1.StringValues{}
	request := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{web}}
	const wantJSON = `{"components":[{"args":{"values":[]},"componentId":"web","containerPort":8080,"image":"` + testImage + `","kind":"web","readinessProbe":{"failureThreshold":3,"path":"/healthz","periodSeconds":5,"port":8080,"timeoutSeconds":2},"replicas":1}],"schemaVersion":"1"}`
	const wantDigest = "sha256:91d849217d526d3e769706ce86b709199301184b921d357ab8b05f5e3749c7c2"
	const wantFingerprint = "sha256:99fa3c2dfbde1a8c9c5faa9467a6479973e7e1dfcfc74ec318bd8606052a01f4"
	for _, tc := range []struct {
		name      string
		normalize func() (Normalized, error)
	}{
		{"DL01", func() (Normalized, error) { return NormalizeDL01(request, Version1) }},
		{"V1", func() (Normalized, error) { return NormalizeV1(request, Version1) }},
		{"V2", func() (Normalized, error) { return NormalizeV1(request, Version2) }},
		{"V3", func() (Normalized, error) { return NormalizeV1(request, Version3) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.normalize()
			if err != nil {
				t.Fatal(err)
			}
			if string(got.JSON) != wantJSON || got.Digest != wantDigest || got.ComponentFingerprints["web"] != wantFingerprint {
				t.Fatalf("legacy snapshot changed: JSON %s, digest %s, fingerprints %v", got.JSON, got.Digest, got.ComponentFingerprints)
			}
		})
	}

	web.Route = &ioriv1.ExternalRef{Id: "public", Version: "1"}
	_, legacyErr := NormalizeDL01(request, Version1)
	_, err := NormalizeV1(request, Version1)
	var legacy, current *Violation
	if !errors.As(legacyErr, &legacy) || !errors.As(err, &current) || *legacy != *current ||
		legacy.Field != "/components/0/route" || legacy.Reason != "UNSUPPORTED" {
		t.Fatalf("legacy route refusal changed: DL01=%v, V1=%v", legacyErr, err)
	}
	if _, err := NormalizeDL01(request, Version2); err == nil || err.Error() != "normalization version 2 is unavailable" {
		t.Fatalf("DL01 accepted version 2: %v", err)
	}
	if _, err := NormalizeV1(request, Version4+1); err == nil || err.Error() != "normalization version 5 is unavailable" {
		t.Fatalf("NormalizeV1 accepted an unavailable version: %v", err)
	}
}

func TestNormalizeV1RouteFingerprint(t *testing.T) {
	route := &ioriv1.ExternalRef{Id: "Public.Example_~-1", Version: "V-0001"}
	web := testWeb("web", route)
	api := testWeb("api", nil)
	request := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{web, api}}
	original := proto.CloneOf(request)
	normalized, err := NormalizeV1(request, Version2)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(request, original) {
		t.Fatal("normalization mutated the request")
	}
	wantRoute := []byte(`"route":{"id":"Public.Example_~-1","version":"V-0001"}`)
	if !bytes.Contains(normalized.JSON, wantRoute) || !proto.Equal(normalized.Spec.Components[1].Route, route) {
		t.Fatalf("normalized route changed: %s", normalized.JSON)
	}
	production, err := NormalizeV1(request, Version3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(production.JSON, normalized.JSON) || production.Digest != normalized.Digest ||
		!maps.Equal(production.ComponentFingerprints, normalized.ComponentFingerprints) {
		t.Fatal("version 3 changed the bytes or hashes of a version 2 route-bearing declaration")
	}

	request.Components = []*ioriv1.ComponentSpec{api, web}
	reordered, err := NormalizeV1(request, Version2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reordered.JSON, normalized.JSON) || reordered.Digest != normalized.Digest ||
		!maps.Equal(reordered.ComponentFingerprints, normalized.ComponentFingerprints) {
		t.Fatal("component order changed the canonical snapshot or hashes")
	}

	route.Version = "v-0001"
	changed, err := NormalizeV1(request, Version2)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Digest == normalized.Digest ||
		changed.ComponentFingerprints["web"] == normalized.ComponentFingerprints["web"] ||
		changed.ComponentFingerprints["api"] != normalized.ComponentFingerprints["api"] {
		t.Fatal("changing the exact route version must change the spec and its owning component only")
	}
}

func TestNormalizeV1RouteValidation(t *testing.T) {
	opaqueValue := "A" + strings.Repeat("._~-", 31) + "Z09"
	request := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		testWeb("web", &ioriv1.ExternalRef{Id: opaqueValue, Version: opaqueValue}),
		testWeb("api", &ioriv1.ExternalRef{Id: strings.ToLower(opaqueValue), Version: opaqueValue}),
	}}
	if _, err := NormalizeV1(request, Version2); err != nil {
		t.Fatalf("valid case-sensitive route IDs of 128 characters: %v", err)
	}

	for _, tc := range []struct {
		name    string
		id      string
		version string
		field   string
		reason  string
	}{
		{"empty ID", "", "1", "/components/1/route/id", "FORMAT"},
		{"empty version", "public", "", "/components/1/route/version", "FORMAT"},
		{"non-ASCII ID", "é", "1", "/components/1/route/id", "FORMAT"},
		{"URL ID", "https://example.com", "1", "/components/1/route/id", "FORMAT"},
		{"leading punctuation", "public", ".1", "/components/1/route/version", "FORMAT"},
		{"trailing newline", "public", "1\n", "/components/1/route/version", "FORMAT"},
		{"overlong ID", opaqueValue + "1", "1", "/components/1/route/id", "FORMAT"},
		{"overlong version", "public", opaqueValue + "1", "/components/1/route/version", "FORMAT"},
		{"duplicate reference", opaqueValue, opaqueValue, "/components/1/route/id", "DUPLICATE"},
		{"duplicate ID with different version", opaqueValue, "new", "/components/1/route/id", "DUPLICATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request.Components[1].Route = &ioriv1.ExternalRef{Id: tc.id, Version: tc.version}
			for _, version := range []int64{Version2, Version3} {
				_, err := NormalizeV1(request, version)
				var violation *Violation
				if !errors.As(err, &violation) || violation.Field != tc.field || violation.Reason != tc.reason {
					t.Fatalf("rule version %d got %v, want %s at %s", version, err, tc.reason, tc.field)
				}
			}
		})
	}
}
