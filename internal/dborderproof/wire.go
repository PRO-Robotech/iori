// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderproof

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// MaxValidity caps the lifetime of any database order proof.
const MaxValidity = 30 * time.Second

type claims struct {
	Issuer      string             `json:"iss"`
	Audience    string             `json:"aud"`
	Scope       dborderowner.Scope `json:"scope"`
	ID          string             `json:"jti"`
	IssuedAt    string             `json:"iat"`
	ExpiresAt   string             `json:"exp"`
	Fact        string             `json:"factDigest"`
	Correlation string             `json:"correlationDigest,omitempty"`
}

type evidence struct {
	fact          string
	correlation   string
	permitExpires time.Time
}

func sign(ctx context.Context, signer *Signer, role Role, expected evidence, valid bool, check currentCheck) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if signer.role != role || !valid || expected.fact == "" || (nativeRole(role) && expected.correlation == "") {
		return nil, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, MaxValidity)
	defer cancel()
	allowed, until, err := check(ctx)
	now := time.Now().UTC()
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if !allowed {
		return nil, dborderowner.ErrDenied
	}
	if !validTime(until) {
		return nil, dborderowner.ErrUnavailable
	}
	expires := earlier(until, now.Add(MaxValidity))
	if role == PublicationRole && signer.settings.EnvironmentScoped {
		deadline, _ := ctx.Deadline()
		expires = earlier(expires, deadline)
	}
	if role == PermitRole {
		if expires.Before(expected.permitExpires) {
			return nil, dborderowner.ErrDenied
		}
		expires = expected.permitExpires
	}
	if !now.Before(expires) {
		return nil, dborderowner.ErrUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	header, err := segment(struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      Role   `json:"typ"`
	}{"Ed25519", signer.key.KeyID, role})
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	bare, err := segment(claims{Issuer: signer.key.Issuer, Audience: signer.settings.Audience, Scope: signer.settings.Scope, ID: id.String(),
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: expires.UTC().Format(time.RFC3339Nano),
		Fact: expected.fact, Correlation: expected.correlation})
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	input := header + "." + bare
	proof := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.key.PrivateKey, []byte(input)))
	if ctx.Err() != nil || !time.Now().Before(expires) {
		return nil, dborderowner.ErrUnavailable
	}
	if len(proof) > jwsv1.MaxProofBytes {
		return nil, dborderowner.ErrInvalid
	}
	return []byte(proof), nil
}

func verify(ctx context.Context, verifier *Verifier, role Role, raw []byte, expected evidence, valid bool, check currentCheck) (dborderowner.ProofVerification, error) {
	var none dborderowner.ProofVerification
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	key, enrolled := verifier.keys[role]
	if !enrolled || !valid || expected.fact == "" || len(raw) > jwsv1.MaxProofBytes {
		return none, nil
	}
	var c claims
	parsed, ok := jwsv1.Decode(string(raw), string(role), &c)
	if !ok || parsed.KeyID != key.KeyID || c.Issuer != key.Issuer || c.Audience != verifier.settings.Audience ||
		c.Scope != verifier.settings.Scope || !jwsv1.ValidJTI(c.ID) || c.Fact != expected.fact ||
		(!nativeRole(role) && c.Correlation != "") || (nativeRole(role) && !workloaddelivery.ValidMaterialDigest(c.Correlation)) ||
		(expected.correlation != "" && c.Correlation != expected.correlation) ||
		!ed25519.Verify(key.PublicKey, parsed.SigningInput, parsed.Signature) {
		return none, nil
	}
	now := time.Now()
	issued, expires := proofTime(c.IssuedAt), proofTime(c.ExpiresAt)
	if issued.IsZero() || issued.After(now) || !now.Before(expires) || !issued.Before(expires) || expires.Sub(issued) > MaxValidity ||
		(role == PermitRole && !expires.Equal(expected.permitExpires)) {
		return none, nil
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	allowed, until, err := check(ctx)
	now = time.Now()
	if err != nil || ctx.Err() != nil || !now.Before(expires) {
		return none, dborderowner.ErrUnavailable
	}
	if !allowed {
		return none, nil
	}
	if !validTime(until) || !now.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	if role == PermitRole && until.Before(expires) {
		return none, nil
	}
	return dborderowner.ProofVerification{ValidUntil: earlier(until, expires)}, nil
}

func nativeRole(role Role) bool { return role == ResourcesRole || role == PublicationRole }

func proofTime(text string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, text)
	if err != nil || !validTime(t) || t.UTC().Format(time.RFC3339Nano) != text {
		return time.Time{}
	}
	return t
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func segment(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canonical), nil
}

// The wire envelope is JCS. The digest uses lossless typed encoding so order
// revisions and generations above 2^53 keep their exact integer value.
func digest(fact any) string {
	raw, err := json.Marshal(fact)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

func permitEvidence(fact dborderowner.EffectPermit) evidence {
	fact.ExpiresAt = fact.ExpiresAt.UTC()
	return evidence{fact: digest(fact), permitExpires: fact.ExpiresAt}
}

func nativeEvidence(fact dborderowner.NativeEffectAttestation) evidence {
	for i := range fact.Effects {
		d, r := &fact.Effects[i].Dispatch, &fact.Effects[i].Resolution
		d.ConsumedAt = d.ConsumedAt.UTC()
		d.Permit.ExpiresAt = d.Permit.ExpiresAt.UTC()
		r.ResolvedAt = r.ResolvedAt.UTC()
	}
	projectionDigest := digest(fact.Resources)
	if fact.Publication != (dborderowner.PublicationAttestation{}) {
		projectionDigest = digest(fact.Publication)
	}
	return evidence{fact: projectionDigest, correlation: digest(fact)}
}
