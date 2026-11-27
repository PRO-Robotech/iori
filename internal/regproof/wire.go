// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package regproof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/gowebpki/jcs"
)

const (
	signatureAlgorithm = "Ed25519"
	// The largest compact token allowed by the closed v1 schemas fits in 4 KiB.
	maxProofBytes = 4 << 10
	maxSafeEpoch  = 1<<53 - 1
)

var (
	canonicalID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	catalogRevision = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
	applicationID   = regexp.MustCompile(`^iap-[0-9a-hjkmnp-tv-z]{17}$`)
	environmentID   = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	uuidV4          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type registrationHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
}

type registrationPayload struct {
	Version         int             `json:"sv"`
	Issuer          string          `json:"iss"`
	Audience        string          `json:"aud"`
	JTI             string          `json:"jti"`
	IssuedAt        int64           `json:"iat"`
	ExpiresAt       int64           `json:"exp"`
	Address         json.RawMessage `json:"address"`
	Kind            Kind            `json:"kind"`
	Object          string          `json:"object"`
	Ancestors       []string        `json:"ancestors"`
	CatalogRevision string          `json:"catalogRevision"`
	SourceVersion   string          `json:"sourceVersion"`
	RegisterResult  string          `json:"registerResult"`
}

type compactProof struct {
	header       registrationHeader
	claims       registrationPayload
	signingInput []byte
	signature    []byte
	payload      []byte
}

func decodeProof(raw string) (compactProof, bool) {
	if len(raw) > maxProofBytes || strings.ContainsAny(raw, "\r\n") {
		return compactProof{}, false
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return compactProof{}, false
	}
	encoding := base64.RawURLEncoding.Strict()
	sig, err := encoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return compactProof{}, false
	}
	var header registrationHeader
	headerBytes, err := encoding.DecodeString(parts[0])
	if err != nil || !decodeCanonical(headerBytes, &header) || header.Algorithm != signatureAlgorithm ||
		header.Type != Type || !canonicalID.MatchString(header.KeyID) {
		return compactProof{}, false
	}
	var claims registrationPayload
	payload, err := encoding.DecodeString(parts[1])
	if err != nil || !decodeCanonical(payload, &claims) || claims.Version != 1 ||
		!canonicalID.MatchString(claims.Issuer) || !canonicalID.MatchString(claims.Audience) {
		return compactProof{}, false
	}
	return compactProof{
		header:       header,
		claims:       claims,
		signingInput: []byte(raw[:len(parts[0])+1+len(parts[1])]),
		signature:    sig,
		payload:      payload,
	}, true
}

// The canonical encoding of the typed object must equal the original bytes.
// Round-tripping through the closed schema rejects unknown, missing, duplicate,
// and case-folded member names, even if encoding/json would accept them.
func decodeCanonical(data []byte, target any) bool {
	if json.Unmarshal(data, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return false
	}
	canonical, err := jcs.Transform(encoded)
	return err == nil && bytes.Equal(canonical, data)
}

func (p registrationPayload) validate(now time.Time) (Address, error) {
	if !uuidV4.MatchString(p.JTI) {
		return Address{}, invalid("registrationProof.jti")
	}
	if p.IssuedAt < 0 || p.IssuedAt > maxSafeEpoch || time.Unix(p.IssuedAt, 0).After(now.Add(5*time.Second)) {
		return Address{}, invalid("registrationProof.iat")
	}
	if p.ExpiresAt > maxSafeEpoch || p.ExpiresAt <= p.IssuedAt ||
		p.ExpiresAt-p.IssuedAt > 300 || !now.Before(time.Unix(p.ExpiresAt, 0)) {
		return Address{}, invalid("registrationProof.exp")
	}
	if !p.Kind.valid() {
		return Address{}, invalid("registrationProof.kind")
	}
	var address Address
	if !decodeCanonical(p.Address, &address) || !address.valid(p.Kind) {
		return Address{}, invalid("registrationProof.address")
	}
	if p.Object != p.Kind.object(address.resourceID(p.Kind)) {
		return Address{}, invalid("registrationProof.object")
	}
	if !validAncestorShape(p.Kind, p.Ancestors) {
		return Address{}, invalid("registrationProof.ancestors")
	}
	if !catalogRevision.MatchString(p.CatalogRevision) {
		return Address{}, invalid("registrationProof.catalogRevision")
	}
	version, err := time.Parse(time.RFC3339, p.SourceVersion)
	if err != nil || version.UTC().Format(time.RFC3339) != p.SourceVersion {
		return Address{}, invalid("registrationProof.sourceVersion")
	}
	if p.RegisterResult != "ok" {
		return Address{}, invalid("registrationProof.registerResult")
	}
	return address, nil
}

func (k Kind) valid() bool { return k == Application || k == Environment }

func (k Kind) object(id string) string { return "iori_" + string(k) + ":" + id }

func (a Address) valid(kind Kind) bool {
	if !canonicalID.MatchString(a.AccountID) || !canonicalID.MatchString(a.ProjectID) || !applicationID.MatchString(a.ApplicationID) {
		return false
	}
	switch kind {
	case Application:
		return a.EnvironmentID == ""
	case Environment:
		return environmentID.MatchString(a.EnvironmentID)
	default:
		return false
	}
}

func (a Address) resourceID(kind Kind) string {
	if kind == Environment {
		return a.EnvironmentID
	}
	return a.ApplicationID
}

func (a Address) ancestors(kind Kind) []string {
	project, account := "project:"+a.ProjectID, "account:"+a.AccountID
	if kind == Environment {
		return []string{Application.object(a.ApplicationID), project, account}
	}
	return []string{project, account}
}

func validAncestorShape(kind Kind, ancestors []string) bool {
	if kind == Environment {
		if len(ancestors) != 3 || !validReference(ancestors[0], Application.object("")) {
			return false
		}
		ancestors = ancestors[1:]
	}
	return len(ancestors) == 2 && validReference(ancestors[0], "project:") && validReference(ancestors[1], "account:")
}

func validReference(object, prefix string) bool {
	id, ok := strings.CutPrefix(object, prefix)
	return ok && canonicalID.MatchString(id)
}
