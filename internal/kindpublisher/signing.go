// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/gowebpki/jcs"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	sigbundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	sigcommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	sigdsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	maxBundle        = 32 << 10
	statementType    = "https://in-toto.io/Statement/v1"
	statementPayload = "application/vnd.in-toto+json"
)

type certificateVerifier func(chain []byte, intermediatePEM, rootPEM string, now time.Time) error

type publisherKey struct {
	private *ecdsa.PrivateKey
	public  []byte
	hint    string
}

func loadPublisherKey(rawKey, rawCertificate, issuer, root []byte, now time.Time, verify certificateVerifier) (publisherKey, error) {
	invalid := errors.New("the publisher requires a matching OpenBao-issued P-256 PKCS#8 code signing identity")
	block, rest := pem.Decode(rawKey)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return publisherKey{}, invalid
	}
	defer clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return publisherKey{}, invalid
	}
	private, ok := key.(*ecdsa.PrivateKey)
	if !ok || private.Curve != elliptic.P256() {
		return publisherKey{}, invalid
	}
	pair, err := tls.X509KeyPair(rawCertificate, rawKey)
	if err != nil || pair.Leaf == nil {
		return publisherKey{}, invalid
	}
	if err := verify(rawCertificate, string(issuer), string(root), now); err != nil {
		return publisherKey{}, err
	}
	return newPublisherKey(private, pair.Leaf.RawSubjectPublicKeyInfo), nil
}

func newPublisherKey(private *ecdsa.PrivateKey, spki []byte) publisherKey {
	fingerprint := sha256.Sum256(spki)
	return publisherKey{
		private: private,
		public:  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		hint:    base64.StdEncoding.EncodeToString(fingerprint[:]),
	}
}

func (k publisherKey) Public() crypto.PublicKey {
	return &k.private.PublicKey
}

func (k publisherKey) KeyID() (string, error) { return k.hint, nil }

func (k publisherKey) Sign(ctx context.Context, input []byte) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	digest := sha256.Sum256(input)
	return k.private.Sign(rand.Reader, digest[:], crypto.SHA256)
}

func (k publisherKey) Verify(ctx context.Context, input, signature []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	digest := sha256.Sum256(input)
	if !ecdsa.VerifyASN1(&k.private.PublicKey, digest[:], signature) {
		return errors.New("invalid publisher DSSE signature")
	}
	return nil
}

type imageStatement struct {
	Type          string             `json:"_type"`
	PredicateType string             `json:"predicateType"`
	Subject       []statementSubject `json:"subject"`
	Predicate     map[string]any     `json:"predicate"`
}

type statementSubject struct {
	Digest      map[string]string          `json:"digest"`
	Annotations map[string]json.RawMessage `json:"annotations,omitempty"`
}

func (k publisherKey) signBundle(ctx context.Context, expected subject) ([]byte, error) {
	if !carrierSHA256.MatchString(expected.digest) {
		return nil, errors.New("signature requires an exact SHA-256 image digest")
	}
	entry := statementSubject{Digest: map[string]string{"sha256": strings.TrimPrefix(expected.digest, "sha256:")}}
	if expected.referenceAnnotation != "" {
		annotation, _ := json.Marshal(expected.image)
		entry.Annotations = map[string]json.RawMessage{expected.referenceAnnotation: annotation}
	}
	statement, err := json.Marshal(imageStatement{
		Type: statementType, PredicateType: signatureType, Subject: []statementSubject{entry}, Predicate: map[string]any{},
	})
	if err != nil {
		return nil, err
	}
	signer, err := dsse.NewEnvelopeSigner(k)
	if err != nil {
		return nil, err
	}
	envelope, err := signer.SignPayload(ctx, statementPayload, statement)
	if err != nil {
		return nil, err
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(envelope.Signatures[0].Sig)
	if err != nil {
		return nil, err
	}
	raw, err := protojson.Marshal(&sigbundle.Bundle{
		MediaType: bundleMedia,
		VerificationMaterial: &sigbundle.VerificationMaterial{
			Content: &sigbundle.VerificationMaterial_PublicKey{PublicKey: &sigcommon.PublicKeyIdentifier{Hint: k.hint}},
		},
		Content: &sigbundle.Bundle_DsseEnvelope{DsseEnvelope: &sigdsse.Envelope{
			Payload: statement, PayloadType: envelope.PayloadType,
			// Cosign's key-only verifier selects the key through VerificationMaterial.
			Signatures: []*sigdsse.Signature{{Sig: signature}},
		}},
	})
	if err != nil || len(raw) > maxBundle {
		return nil, errors.New("publisher could not encode the bounded Sigstore bundle")
	}
	return raw, nil
}

func (k publisherKey) verifyBundle(ctx context.Context, raw []byte, expected subject) error {
	envelope, hint, err := parseImageBundle(raw, expected)
	if err != nil {
		return err
	}
	if hint != k.hint {
		return errors.New("Sigstore bundle belongs to a different publisher key")
	}
	verifier, err := dsse.NewEnvelopeVerifier(k)
	if err != nil {
		return err
	}
	_, err = verifier.Verify(ctx, envelope)
	return err
}

func parseImageBundle(raw []byte, expected subject) (*dsse.Envelope, string, error) {
	invalid := errors.New("invalid key-only Sigstore bundle for the expected OCI image")
	var bundle sigbundle.Bundle
	if len(raw) == 0 || len(raw) > maxBundle || !carrierSHA256.MatchString(expected.digest) ||
		protojson.Unmarshal(raw, &bundle) != nil || bundle.MediaType != bundleMedia {
		return nil, "", invalid
	}
	material := bundle.GetVerificationMaterial()
	envelope := bundle.GetDsseEnvelope()
	hint := material.GetPublicKey().GetHint()
	if hint == "" || len(material.GetTlogEntries()) != 0 || material.GetTimestampVerificationData() != nil ||
		envelope.GetPayloadType() != statementPayload || len(envelope.GetSignatures()) != 1 {
		return nil, "", invalid
	}
	signature := envelope.GetSignatures()[0]
	// Cosign-generated receipts can omit the DSSE key ID and carry the hint
	// only in VerificationMaterial.
	if len(signature.GetSig()) == 0 || (signature.GetKeyid() != "" && signature.GetKeyid() != hint) ||
		!matchesImageStatement(envelope.GetPayload(), expected) {
		return nil, "", invalid
	}
	return &dsse.Envelope{
		PayloadType: envelope.PayloadType, Payload: base64.StdEncoding.EncodeToString(envelope.Payload),
		Signatures: []dsse.Signature{{KeyID: signature.Keyid, Sig: base64.StdEncoding.EncodeToString(signature.Sig)}},
	}, hint, nil
}

func matchesImageStatement(raw []byte, expected subject) bool {
	if _, err := jcs.Transform(raw); err != nil {
		return false
	}
	var statement imageStatement
	if json.Unmarshal(raw, &statement) != nil || statement.Type != statementType || statement.PredicateType != signatureType ||
		len(statement.Subject) != 1 || len(statement.Subject[0].Digest) != 1 ||
		statement.Subject[0].Digest["sha256"] != strings.TrimPrefix(expected.digest, "sha256:") {
		return false
	}
	if expected.referenceAnnotation == "" {
		return true
	}
	var reference string
	return json.Unmarshal(statement.Subject[0].Annotations[expected.referenceAnnotation], &reference) == nil && reference == expected.image
}
