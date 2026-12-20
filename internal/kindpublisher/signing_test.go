// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"

	sigbundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	sigdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sigrekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func newTestPublisherKey(t *testing.T) publisherKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return newPublisherKey(key, spki)
}

func TestPublisherBundleVerifiesTheSignedImageAndKey(t *testing.T) {
	key := newTestPublisherKey(t)
	neighbor := newTestPublisherKey(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	expected := subject{digest: digest, image: destinationHost + "/iori/apps/" + fixtureAccount + "--" + fixtureApplication + "@" + digest, referenceAnnotation: applicationAnnotation}
	bundle, err := key.signBundle(t.Context(), expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.verifyBundle(t.Context(), bundle, expected); err != nil {
		t.Fatal(err)
	}
	if neighbor.verifyBundle(t.Context(), bundle, expected) == nil {
		t.Fatal("bundle was verified with a different key")
	}
	foreign := expected
	foreign.image = strings.Replace(expected.image, fixtureAccount, "acc10000000000000001", 1)
	if key.verifyBundle(t.Context(), bundle, foreign) == nil {
		t.Fatal("bundle from a different repository was accepted at the same image digest")
	}
	for _, tc := range []struct {
		name string
		edit func(*sigbundle.Bundle)
		want bool
	}{
		{"envelope key ID matches the bundle hint", func(b *sigbundle.Bundle) { b.GetDsseEnvelope().Signatures[0].Keyid = key.hint }, true},
		{"changed signature", func(b *sigbundle.Bundle) { b.GetDsseEnvelope().Signatures[0].Sig[2] ^= 1 }, false},
		{"wrong envelope key ID", func(b *sigbundle.Bundle) { b.GetDsseEnvelope().Signatures[0].Keyid = "foreign" }, false},
		{"extra signature", func(b *sigbundle.Bundle) {
			b.GetDsseEnvelope().Signatures = append(b.GetDsseEnvelope().Signatures, &sigdsse.Signature{Sig: []byte("extra")})
		}, false},
		{"transparency evidence outside the installed profile", func(b *sigbundle.Bundle) {
			b.VerificationMaterial.TlogEntries = []*sigrekor.TransparencyLogEntry{{}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var original sigbundle.Bundle
			if err := protojson.Unmarshal(bundle, &original); err != nil {
				t.Fatal(err)
			}
			tc.edit(&original)
			raw, err := protojson.Marshal(&original)
			if err != nil {
				t.Fatal(err)
			}
			if err := key.verifyBundle(t.Context(), raw, expected); (err == nil) != tc.want {
				t.Fatalf("wanted accepted=%t, got %v", tc.want, err)
			}
		})
	}
}
