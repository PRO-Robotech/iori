// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"filippo.io/edwards25519"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/gowebpki/jcs"
)

const (
	// MaxAttestationBytes bounds the detached DSSE envelope before decoding.
	MaxAttestationBytes = 512 << 10
	attestationPayload  = "application/vnd.in-toto+json"
	attestationType     = "https://in-toto.io/Statement/v1"
	provenanceType      = "https://slsa.dev/provenance/v1"
)

var gitCommitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// AttestationPolicy pins one signing key and one SLSA build definition.
// UsableFor and RequirePlatformAttestations apply to the owner's decision.
type AttestationPolicy struct {
	SourceURI                   string
	BuilderID                   string
	BuildType                   string
	KeyID                       string
	Key                         ed25519.PublicKey
	ExternalParameters          json.RawMessage
	UsableFor                   time.Duration
	RequirePlatformAttestations bool
}

// AttestationVerifier verifies detached DSSE envelopes with immutable policy.
type AttestationVerifier struct {
	sourceURI          string
	builderID          string
	buildType          string
	keyID              string
	key                ed25519.PublicKey
	externalParameters []byte
}

func NewAttestationVerifier(policy AttestationPolicy) (*AttestationVerifier, error) {
	if !validAttestationURI(policy.SourceURI) || !validAttestationURI(policy.BuilderID) ||
		!validAttestationURI(policy.BuildType) || !wireID.MatchString(policy.KeyID) {
		return nil, errors.New("invalid trusted-build identity")
	}
	point, err := new(edwards25519.Point).SetBytes(policy.Key)
	if err != nil || !bytes.Equal(point.Bytes(), policy.Key) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) != 0 {
		return nil, errors.New("invalid trusted-build Ed25519 public key")
	}
	parameters, valid := decodeAttestationObject(policy.ExternalParameters)
	if !valid {
		return nil, errors.New("trusted-build external parameters must be a JSON object")
	}
	canonical, err := json.Marshal(parameters)
	if err != nil {
		return nil, errors.New("invalid trusted-build external parameters")
	}
	return &AttestationVerifier{
		sourceURI: policy.SourceURI, builderID: policy.BuilderID, buildType: policy.BuildType,
		keyID: policy.KeyID, key: bytes.Clone(policy.Key), externalParameters: canonical,
	}, nil
}

// TrustedBuildPolicyDigest returns the sha256 fingerprint of the rule set
// applied by CheckManifest. It uses the verified public key and build parameters.
func TrustedBuildPolicyDigest(id TrustedBuildPolicy, policy AttestationPolicy) (string, error) {
	if !validTrustedBuildProfile(&id, "") || policy.UsableFor <= 0 {
		return "", errors.New("invalid trusted-build scope or proof lifetime")
	}
	verifier, err := NewAttestationVerifier(policy)
	if err != nil {
		return "", err
	}
	return verifier.policyDigest(id, policy.UsableFor, policy.RequirePlatformAttestations)
}

func (v *AttestationVerifier) policyDigest(id TrustedBuildPolicy, usableFor time.Duration, requirePlatforms bool) (string, error) {
	// The verifier compares canonical encoding/json bytes, including the
	// exact spelling of numbers. JCS must not re-encode those numbers.
	parameters := sha256.Sum256(v.externalParameters)
	document, err := json.Marshal(struct {
		Version                     int    `json:"version"`
		PolicyID                    string `json:"policyId"`
		PolicyRevision              string `json:"policyRevision"`
		SourceURI                   string `json:"sourceUri"`
		BuilderID                   string `json:"builderId"`
		BuildType                   string `json:"buildType"`
		KeyID                       string `json:"keyId"`
		ED25519PublicKey            []byte `json:"ed25519PublicKey"`
		ExternalParametersSHA256    string `json:"externalParametersSha256"`
		UsableFor                   string `json:"usableFor"`
		RequirePlatformAttestations bool   `json:"requirePlatformAttestations"`
	}{
		Version: 1, PolicyID: id.ID, PolicyRevision: id.Revision, SourceURI: v.sourceURI, BuilderID: v.builderID,
		BuildType: v.buildType, KeyID: v.keyID, ED25519PublicKey: v.key, ExternalParametersSHA256: hex.EncodeToString(parameters[:]),
		UsableFor: usableFor.String(), RequirePlatformAttestations: requirePlatforms,
	})
	if err != nil {
		return "", errors.New("could not encode the trusted-build rule set")
	}
	canonical, err := jcs.Transform(document)
	if err != nil {
		return "", errors.New("could not canonicalize the trusted-build rule set")
	}
	digest := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// Verify binds an authenticated SLSA provenance statement to the exact
// registry/repository and OCI digest. The returned digest hashes the envelope.
func (v *AttestationVerifier) Verify(envelope []byte, subjectName, digest string) (string, bool) {
	if v == nil || len(v.key) != ed25519.PublicKeySize || len(subjectName) > 512 || !digestPattern.MatchString(digest) {
		return "", false
	}
	image, err := spec.ParseImage(subjectName + "@" + digest)
	if err != nil || image.Registry+"/"+image.Repository != subjectName || image.Digest != digest {
		return "", false
	}
	object, valid := decodeAttestationObject(envelope)
	if !valid || !object.hasOnly("payloadType", "payload", "signatures") || object.text("payloadType") != attestationPayload {
		return "", false
	}
	signature := object.singleObject("signatures")
	if !signature.hasOnly("keyid", "sig") || signature.text("keyid") != v.keyID {
		return "", false
	}
	payload, payloadValid := decodeAttestationBase64(object.text("payload"))
	sig, sigValid := decodeAttestationBase64(signature.text("sig"))
	if !payloadValid || !sigValid || len(sig) != ed25519.SignatureSize {
		return "", false
	}
	pae := fmt.Appendf(make([]byte, 0, len(payload)+64), "DSSEv1 %d %s %d ", len(attestationPayload), attestationPayload, len(payload))
	pae = append(pae, payload...)
	if !ed25519.Verify(v.key, pae, sig) {
		return "", false
	}
	statement, valid := decodeAttestationObject(payload)
	if !valid || !v.matchesStatement(statement, subjectName, strings.TrimPrefix(digest, "sha256:")) {
		return "", false
	}
	hash := sha256.Sum256(envelope)
	return "sha256:" + hex.EncodeToString(hash[:]), true
}

func (v *AttestationVerifier) matchesStatement(statement attestationObject, name, digest string) bool {
	if !statement.hasOnly("_type", "predicateType", "subject", "predicate") ||
		statement.text("_type") != attestationType || statement.text("predicateType") != provenanceType {
		return false
	}
	subject := statement.singleObject("subject")
	if !subject.hasOnly("name", "digest") || subject.text("name") != name ||
		!subject.object("digest").hasOnly("sha256") || subject.object("digest").text("sha256") != digest {
		return false
	}
	predicate := statement.object("predicate")
	return predicate.hasOnly("buildDefinition", "runDetails") &&
		v.matchesBuildDefinition(predicate.object("buildDefinition")) && v.matchesRunDetails(predicate.object("runDetails"))
}

func (v *AttestationVerifier) matchesBuildDefinition(definition attestationObject) bool {
	if !definition.hasOnly("buildType", "externalParameters", "internalParameters", "resolvedDependencies") ||
		definition.text("buildType") != v.buildType || !definition.optionalObject("internalParameters") ||
		!v.matchesResolvedSource(definition) {
		return false
	}
	parameters := definition.object("externalParameters")
	canonical, err := json.Marshal(parameters)
	return parameters != nil && err == nil && bytes.Equal(v.externalParameters, canonical)
}

func (v *AttestationVerifier) matchesResolvedSource(definition attestationObject) bool {
	dependencies, _ := definition["resolvedDependencies"].([]any)
	found := false
	for _, entry := range dependencies {
		dependency, _ := entry.(map[string]any)
		resource := attestationObject(dependency)
		if !validAttestationResource(resource) {
			return false
		}
		if resource.text("uri") != v.sourceURI {
			continue
		}
		digest := resource.object("digest")
		commit := digest.text("gitCommit")
		if found || !digest.hasOnly("gitCommit") || !gitCommitPattern.MatchString(commit) || strings.Trim(commit, "0") == "" {
			return false
		}
		found = true
	}
	return found
}

func (v *AttestationVerifier) matchesRunDetails(details attestationObject) bool {
	if !details.hasOnly("builder", "metadata", "byproducts") || !details.optionalResources("byproducts") {
		return false
	}
	builder := details.object("builder")
	if !builder.hasOnly("id", "version", "builderDependencies") || builder.text("id") != v.builderID ||
		!builder.optionalResources("builderDependencies") {
		return false
	}
	if version, exists := builder["version"]; exists && !attestationStrings(version) {
		return false
	}
	if _, exists := details["metadata"]; !exists {
		return true
	}
	metadata := details.object("metadata")
	if !metadata.hasOnly("invocationId", "startedOn", "finishedOn") {
		return false
	}
	if id, exists := metadata["invocationId"]; exists {
		if _, valid := id.(string); !valid {
			return false
		}
	}
	for _, field := range []string{"startedOn", "finishedOn"} {
		if _, exists := metadata[field]; exists {
			if _, err := time.Parse(time.RFC3339Nano, metadata.text(field)); err != nil {
				return false
			}
		}
	}
	return true
}

type attestationObject map[string]any

func decodeAttestationObject(raw []byte) (attestationObject, bool) {
	if len(raw) == 0 || len(raw) > MaxAttestationBytes || !utf8.Valid(raw) {
		return nil, false
	}
	// Validate uniqueness, Unicode escapes, nesting and trailing data with JCS.
	// Decode the input bytes to preserve exact number spellings for the allowlist.
	if _, err := jcs.Transform(raw); err != nil {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object attestationObject
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, false
	}
	return object, true
}

func (o attestationObject) hasOnly(fields ...string) bool {
	if o == nil || len(o) > len(fields) {
		return false
	}
	for field := range o {
		if !slices.Contains(fields, field) {
			return false
		}
	}
	return true
}

func (o attestationObject) text(field string) string {
	text, _ := o[field].(string)
	return text
}

func (o attestationObject) object(field string) attestationObject {
	object, _ := o[field].(map[string]any)
	return object
}

func (o attestationObject) singleObject(field string) attestationObject {
	values, _ := o[field].([]any)
	if len(values) != 1 {
		return nil
	}
	object, _ := values[0].(map[string]any)
	return object
}

func (o attestationObject) optionalObject(field string) bool {
	_, exists := o[field]
	return !exists || o.object(field) != nil
}

func (o attestationObject) optionalResources(field string) bool {
	value, exists := o[field]
	if !exists {
		return true
	}
	resources, valid := value.([]any)
	if !valid {
		return false
	}
	for _, entry := range resources {
		resource, _ := entry.(map[string]any)
		if !validAttestationResource(resource) {
			return false
		}
	}
	return true
}

func validAttestationResource(resource attestationObject) bool {
	if !resource.hasOnly("name", "uri", "digest", "content", "downloadLocation", "mediaType", "annotations") ||
		!resource.optionalObject("annotations") {
		return false
	}
	for _, field := range []string{"name", "mediaType"} {
		if value, exists := resource[field]; exists {
			if _, valid := value.(string); !valid {
				return false
			}
		}
	}
	for _, field := range []string{"uri", "downloadLocation"} {
		if _, exists := resource[field]; exists && !validAttestationURI(resource.text(field)) {
			return false
		}
	}
	if _, exists := resource["content"]; exists {
		if _, valid := decodeAttestationBase64(resource.text("content")); !valid {
			return false
		}
	}
	if digest, exists := resource["digest"]; exists && !validAttestationResourceDigest(digest) {
		return false
	}
	return resource["uri"] != nil || resource["digest"] != nil || resource["content"] != nil
}

func validAttestationResourceDigest(value any) bool {
	object, _ := value.(map[string]any)
	if len(object) == 0 {
		return false
	}
	for algorithm, encoded := range object {
		digest, valid := encoded.(string)
		if !valid || algorithm == "" || digest == "" ||
			(algorithm == "sha256" && !digestPattern.MatchString("sha256:"+digest)) ||
			(algorithm == "gitCommit" && !gitCommitPattern.MatchString(digest)) {
			return false
		}
	}
	return true
}

func attestationStrings(value any) bool {
	object, valid := value.(map[string]any)
	if !valid {
		return false
	}
	for _, entry := range object {
		if _, valid := entry.(string); !valid {
			return false
		}
	}
	return true
}

func validAttestationURI(value string) bool {
	if len(value) > 2048 || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsSpace) || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.IsAbs() && parsed.User == nil
}

func decodeAttestationBase64(encoded string) ([]byte, bool) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return decoded, err == nil && len(decoded) > 0 && base64.StdEncoding.EncodeToString(decoded) == encoded
}
