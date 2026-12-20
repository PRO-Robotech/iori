// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package ioricred проверяет локальный профиль удостоверений Kaname для Iori CLI.
package ioricred

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	maxTokenBytes = (16 << 10) - len("token=")
	maxPEMBytes   = 16 << 10
)

var (
	// ErrCredential означает отказ локальной проверки удостоверения.
	ErrCredential = errors.New("Kaname access credential did not verify")
	keyIDPattern  = regexp.MustCompile(fmt.Sprintf(`^[A-Za-z0-9._:-]{1,%d}$`, tokenpolicy.KeyIDMaxLen))
	identityID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

type KeyConfig struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	PEMFile   string `json:"pemFile"`
}

type Config struct {
	Issuer         string
	Audience       string
	PortalClientID string
	Keys           []KeyConfig
	// ReadKeyPEM supplies a bounded public-key reader for installed profiles.
	// The default reads only a trusted regular file.
	ReadKeyPEM func(path string, limit int) ([]byte, error)
	// ServiceAccountClients связывает идентификатор ключа клиента с ID служебной учётки.
	ServiceAccountClients map[string]string
}

type pinnedKey struct {
	algorithm string
	publicKey crypto.PublicKey
}

type Verifier struct {
	issuer                string
	audience              string
	portalClientID        string
	serviceAccountClients map[string]string
	keys                  map[string]pinnedKey
}

// Verified содержит удостоверение, канонические ID и сведения о сроке и уровне входа.
type Verified struct {
	Credential    ioriclient.Credential
	ExpiresAt     time.Time
	ACR           string
	ActiveAccount string
}

// New закрепляет ключи издателя из файлов оператора один раз для данного профиля.
func New(config Config) (*Verifier, error) {
	if !validIdentifier(config.Issuer) || !validIdentifier(config.Audience) || len(config.Keys) == 0 ||
		(config.PortalClientID == "" && len(config.ServiceAccountClients) == 0) ||
		(config.PortalClientID != "" && !identityID.MatchString(config.PortalClientID)) {
		return nil, errors.New("Kaname trust profile requires an issuer, audience, pinned keys and an allowed client")
	}

	clients := make(map[string]string, len(config.ServiceAccountClients))
	for client, subject := range config.ServiceAccountClients {
		if !identityID.MatchString(client) || !identityID.MatchString(subject) || client == config.PortalClientID {
			return nil, errors.New("invalid Kaname service-account client binding")
		}
		clients[client] = subject
	}

	readKey := config.ReadKeyPEM
	if readKey == nil {
		readKey = func(path string, limit int) ([]byte, error) {
			return trustedfile.Read(path, limit, false)
		}
	}
	keys := make(map[string]pinnedKey, len(config.Keys))
	for _, entry := range config.Keys {
		if !keyIDPattern.MatchString(entry.ID) || !tokenpolicy.AlgorithmAllowed(entry.Algorithm) {
			return nil, errors.New("invalid pinned Kaname key ID or algorithm")
		}
		if _, duplicate := keys[entry.ID]; duplicate {
			return nil, errors.New("duplicate pinned Kaname key ID")
		}
		publicKey, err := readPublicKey(entry, readKey)
		if err != nil {
			return nil, err
		}
		keys[entry.ID] = pinnedKey{algorithm: entry.Algorithm, publicKey: publicKey}
	}
	return &Verifier{
		issuer: config.Issuer, audience: config.Audience, portalClientID: config.PortalClientID,
		serviceAccountClients: clients, keys: keys,
	}, nil
}

func validIdentifier(value string) bool {
	return value != "" && len(value) <= 2048 && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) == -1
}

func readPublicKey(config KeyConfig, read func(string, int) ([]byte, error)) (crypto.PublicKey, error) {
	raw, err := read(config.PEMFile, maxPEMBytes)
	if err != nil || len(raw) > maxPEMBytes {
		return nil, errors.New("cannot read pinned Kaname public key")
	}
	raw = bytes.TrimSpace(raw)
	block, remainder := pem.Decode(raw)
	if block == nil || !bytes.HasPrefix(raw, []byte("-----BEGIN PUBLIC KEY-----")) ||
		bytes.Count(raw, []byte("-----BEGIN")) != 1 ||
		block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(remainder)) != 0 {
		return nil, errors.New("invalid pinned Kaname public key PEM")
	}
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil || !matchesAlgorithm(config.Algorithm, publicKey) {
		return nil, errors.New("pinned Kaname public key does not match its configured algorithm")
	}
	return publicKey, nil
}

func matchesAlgorithm(algorithm string, key crypto.PublicKey) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return algorithm == tokenpolicy.AlgES256 && k.Curve == elliptic.P256()
	case *rsa.PublicKey:
		return algorithm == tokenpolicy.AlgRS256 && k.N.BitLen() >= tokenpolicy.MinRSAModulusBits
	case ed25519.PublicKey:
		return algorithm == tokenpolicy.AlgEdDSA && len(k) == ed25519.PublicKeySize
	default:
		return false
	}
}

// Verify проверяет подпись и профиль токена. Актуальное разрешение и отзыв проверяет Iori при предъявлении.
func (v *Verifier) Verify(raw string) (Verified, error) {
	if len(raw) == 0 || len(raw) > maxTokenBytes || strings.ContainsAny(raw, "\r\n") {
		return Verified{}, ErrCredential
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return Verified{}, ErrCredential
	}
	encoding := base64.RawURLEncoding.Strict()
	headerBytes, err := encoding.DecodeString(parts[0])
	if err != nil {
		return Verified{}, ErrCredential
	}
	header, ok := decodeObject(headerBytes)
	if !ok || header.text("typ") != tokenpolicy.TokenTypeAccess || !headerSupported(header) {
		return Verified{}, ErrCredential
	}
	kid := header.text("kid")
	algorithm := header.text("alg")
	if !keyIDPattern.MatchString(kid) || !tokenpolicy.AlgorithmAllowed(algorithm) {
		return Verified{}, ErrCredential
	}
	key, found := v.keys[kid]
	sig, err := encoding.DecodeString(parts[2])
	if !found || algorithm != key.algorithm || err != nil ||
		!verifySignature(key.publicKey, raw[:len(parts[0])+1+len(parts[1])], sig) {
		return Verified{}, ErrCredential
	}
	claimBytes, err := encoding.DecodeString(parts[1])
	if err != nil {
		return Verified{}, ErrCredential
	}
	claims, ok := decodeObject(claimBytes)
	if !ok || claims.text("iss") != v.issuer || !claims.hasAudience(v.audience) {
		return Verified{}, ErrCredential
	}
	return v.identity(raw, claims, time.Now())
}

func headerSupported(header jsonObject) bool {
	for name := range header {
		if tokenpolicy.KeySourceHeaderMember(name) {
			return false
		}
	}
	if raw, present := header["b64"]; present && string(raw) != "true" {
		return false
	}
	if raw, present := header["crit"]; present {
		var critical []string
		if json.Unmarshal(raw, &critical) != nil || critical == nil {
			return false
		}
		understood, _ := tokenpolicy.CriticalHeadersUnderstood(critical)
		return understood
	}
	return true
}

func verifySignature(key crypto.PublicKey, signingInput string, signature []byte) bool {
	input := []byte(signingInput)
	switch publicKey := key.(type) {
	case *ecdsa.PublicKey:
		if len(signature) != 64 {
			return false
		}
		digest := sha256.Sum256(input)
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(publicKey, digest[:], r, s)
	case *rsa.PublicKey:
		digest := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature) == nil
	case ed25519.PublicKey:
		return ed25519.Verify(publicKey, input, signature)
	default:
		return false
	}
}

func (v *Verifier) identity(raw string, claims jsonObject, now time.Time) (Verified, error) {
	issued := claims.epoch("iat")
	active := claims.epoch("nbf")
	expires := claims.epoch("exp")
	future := now.Add(tokenpolicy.ClockSkew)
	if issued.IsZero() || active.Before(issued) || !active.Before(expires) || !now.Before(expires) ||
		expires.Sub(issued) > tokenpolicy.MaxTokenTTL || active.After(future) || issued.After(future) {
		return Verified{}, ErrCredential
	}
	if _, constrained := claims["cnf"]; constrained {
		return Verified{}, ErrCredential
	}
	kind, subject := claims.text("kaname_principal_type"), claims.text("kaname_principal_id")
	if !identityID.MatchString(subject) || claims.text("sub") != subject || !identityID.MatchString(claims.text("jti")) {
		return Verified{}, ErrCredential
	}
	account := claims.text("kaname_active_account")
	if _, hasAccount := claims["kaname_active_account"]; hasAccount && !identityID.MatchString(account) {
		return Verified{}, ErrCredential
	}

	var client, acr string
	switch kind {
	case "user":
		client, acr = claims.text("client_id"), claims.text("acr")
		authenticatedAt := claims.epoch("auth_time")
		if client == "" || client != v.portalClientID || acrlevel.Rank(acr) == 0 ||
			authenticatedAt.IsZero() || authenticatedAt.After(issued) {
			return Verified{}, ErrCredential
		}
	case "service_account":
		client = claims.text("kaname_sa_key_id")
		if v.serviceAccountClients[client] != subject || claims.text("kaname_external_id") != client ||
			account == "" || claims.text("kaname_account_id") != account {
			return Verified{}, ErrCredential
		}
	default:
		return Verified{}, ErrCredential
	}
	return Verified{
		Credential:    ioriclient.Credential{Bearer: raw, SubjectID: kind + ":" + subject, ClientID: client, ActiveAccount: account},
		ExpiresAt:     expires,
		ACR:           acr,
		ActiveAccount: account,
	}, nil
}

type jsonObject map[string]json.RawMessage

func decodeObject(data []byte) (jsonObject, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(jsonObject)
	for decoder.More() {
		token, err := decoder.Token()
		name, named := token.(string)
		if err != nil || !named {
			return nil, false
		}
		if _, exists := fields[name]; exists {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	_, err := decoder.Token()
	return fields, err == io.EOF
}

func (o jsonObject) text(key string) string {
	var value string
	_ = json.Unmarshal(o[key], &value)
	return value
}

func (o jsonObject) epoch(key string) time.Time {
	seconds, err := strconv.ParseInt(string(o[key]), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func (o jsonObject) hasAudience(want string) bool {
	if o.text("aud") == want {
		return true
	}
	var audience []string
	if json.Unmarshal(o["aud"], &audience) != nil || !slices.Contains(audience, want) {
		return false
	}
	for _, value := range audience {
		if !validIdentifier(value) {
			return false
		}
	}
	return true
}
