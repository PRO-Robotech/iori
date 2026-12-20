// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package envwithdrawal binds an Iori deletion intent and its Kaname receipt
// to one registration. These proofs do not authenticate a caller.
package envwithdrawal

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	Intent        = "iori-environment-withdrawal-intent+jwt"
	Receipt       = "iori-environment-withdrawal-receipt+jwt"
	Lifetime      = 60 * time.Second
	MaxProofBytes = jwsv1.MaxProofBytes
)

var ErrInvalid = errors.New("environment withdrawal proof is invalid")

// Target is the immutable Iori intent and exact Kaname incarnation.
type Target struct {
	Installation string    `json:"installation"`
	ID           string    `json:"id"`
	Account      string    `json:"account"`
	Project      string    `json:"project"`
	Application  string    `json:"application"`
	Environment  string    `json:"environment"`
	Subject      string    `json:"subject"`
	Revision     int64     `json:"revision,string"`
	Generation   int64     `json:"generation,string"`
	RegisteredAt time.Time `json:"registeredAt"`
}

func (t Target) Valid() bool {
	user, human := strings.CutPrefix(t.Subject, "user:")
	return jwsv1.ValidID(t.Installation) && ids.IsValid(t.ID, "ior") &&
		jwsv1.ValidID(t.Account) && jwsv1.ValidID(t.Project) &&
		jwsv1.ValidApplicationID(t.Application) && jwsv1.ValidEnvironmentID(t.Environment) &&
		human && jwsv1.ValidID(user) && t.Revision > 0 && t.Generation > 0 &&
		validTime(t.RegisteredAt)
}

type claims struct {
	Target
	IssuedAt           int64     `json:"iat"`
	ExpiresAt          int64     `json:"exp"`
	WithdrawnAt        time.Time `json:"withdrawnAt"`
	Certificate        string    `json:"certificate,omitempty"`
	RegistrationClient string    `json:"registrationClientId,omitempty"`
}

type Proof struct {
	Target      Target
	WithdrawnAt time.Time
	Deadline    time.Time
}

func Sign(key ed25519.PrivateKey, kind string, target Target, withdrawnAt, now time.Time) (string, error) {
	return sign(key, kind, target, withdrawnAt, now, "", "")
}

func sign(key ed25519.PrivateKey, kind string, target Target, withdrawnAt, now time.Time, certificate, client string) (string, error) {
	if len(key) != ed25519.PrivateKeySize || !target.Valid() || !validKind(kind, withdrawnAt, now) {
		return "", ErrInvalid
	}
	body := claims{Target: target, IssuedAt: now.Unix(), ExpiresAt: now.Add(Lifetime).Unix(), WithdrawnAt: withdrawnAt,
		Certificate: certificate, RegistrationClient: client}
	proof, err := jwsv1.Sign(key, kind, keyID(key.Public().(ed25519.PublicKey)), body)
	if err != nil {
		return "", ErrInvalid
	}
	return proof, nil
}

func Verify(key ed25519.PublicKey, kind, raw string, now time.Time) (Proof, error) {
	c, wire, ok := decode(kind, raw, now)
	if !ok || c.Certificate != "" || c.RegistrationClient != "" || !validSignature(key, wire) {
		return Proof{}, ErrInvalid
	}
	return c.proof(), nil
}

func decode(kind, raw string, now time.Time) (claims, jwsv1.Compact, bool) {
	var c claims
	wire, ok := jwsv1.Decode(raw, kind, &c)
	return c, wire, ok && c.Valid() && validKind(kind, c.WithdrawnAt, now) &&
		c.IssuedAt > 0 && c.IssuedAt <= now.Add(2*time.Second).Unix() &&
		c.ExpiresAt-c.IssuedAt == int64(Lifetime/time.Second) && c.ExpiresAt > now.Unix()
}

func validSignature(key ed25519.PublicKey, wire jwsv1.Compact) bool {
	return len(key) == ed25519.PublicKeySize && wire.KeyID == keyID(key) &&
		ed25519.Verify(key, wire.SigningInput, wire.Signature)
}

func (c claims) proof() Proof {
	return Proof{Target: c.Target, WithdrawnAt: c.WithdrawnAt, Deadline: time.Unix(c.ExpiresAt, 0).UTC()}
}

func validKind(kind string, withdrawnAt, now time.Time) bool {
	switch kind {
	case Intent:
		return withdrawnAt.IsZero()
	case Receipt:
		return validTime(withdrawnAt) && !withdrawnAt.After(now.Add(2*time.Second))
	default:
		return false
	}
}

func validTime(t time.Time) bool {
	return t.Location() == time.UTC && t.UnixMicro() > 0 && t.Nanosecond()%1000 == 0
}

func keyID(key ed25519.PublicKey) string {
	digest := sha256.Sum256(key)
	return "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:])
}
