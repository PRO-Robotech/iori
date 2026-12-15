// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	controllerInstallation       = "iori.pro-robotech.io/installation-id"
	controllerIssuer             = "iori.pro-robotech.io/kaname-issuer"
	controllerAudience           = "iori.pro-robotech.io/kaname-audience"
	controllerCredentialReady    = "iori.pro-robotech.io/controller-credential-ready"
	controllerCredentialAttempt  = "iori.pro-robotech.io/controller-enrollment-attempt"
	controllerCredentialClientID = "iori.pro-robotech.io/controller-client-id"
	controllerCredentialAccount  = "iori.pro-robotech.io/controller-account-id"
	controllerCredentialSA       = "iori.pro-robotech.io/controller-service-account-id"
	controllerCredentialPeer     = "iori.pro-robotech.io/controller-peer-uri"
	controllerCredentialKeyName  = "iori.pro-robotech.io/controller-key-name"

	ControllerCredentialProfileKey = "profile.json"
	ControllerCredentialPKCS8Key   = "private-key.pem"
	controllerSecretMaxSize        = 64 << 10
)

var (
	ErrControllerEnrollmentClaimed   = errors.New("controller credential enrollment destination already claimed")
	ErrControllerEnrollmentUncertain = errors.New("controller credential Secret write could not be confirmed")
	controllerEnrollmentAttempt      = regexp.MustCompile(`^[a-z2-7]{26}$`)
	controllerEnrollmentAccountID    = regexp.MustCompile(`^acc[0-9a-hjkmnp-tv-z]{17}$`)
	controllerEnrollmentSAID         = regexp.MustCompile(`^sva[0-9a-hjkmnp-tv-z]{17}$`)
	controllerEnrollmentClientID     = regexp.MustCompile(`^soc[0-9a-hjkmnp-tv-z]{17}$`)
)

// ControllerEnrollmentSecretConfig binds the publisher to a Secret seeded by
// the installer. SecretUID is pinned from that installation's seed receipt.
// Intent carries the complete intended identity without a generated attempt.
type ControllerEnrollmentSecretConfig struct {
	KubernetesOrigin string
	RootCAs          *x509.CertPool
	Credential       CredentialProvider
	RequestTimeout   time.Duration
	Namespace        string
	SecretName       string
	SecretUID        string
	Intent           kanameauthority.ControllerEnrollmentIntent
}

// ControllerEnrollmentReceipt is safe to project separately to control-plane
// consumers. It contains public coordinates and the installed key's SPKI pin.
type ControllerEnrollmentReceipt struct {
	Version        int                                         `json:"version"`
	InstallationID string                                      `json:"installationId"`
	Profile        kanameauthority.ControllerCredentialProfile `json:"profile"`
	KeyExpiresAt   time.Time                                   `json:"keyExpiresAt"`
	SPKISHA256     string                                      `json:"spkiSha256"`
}

type ControllerEnrollmentSecretFence struct {
	config   ControllerEnrollmentSecretConfig
	endpoint url.URL
	http     *http.Client

	mu              sync.Mutex
	attempt         string
	claimedVersion  ResourceVersion
	publicationSent bool
}

var _ kanameauthority.ControllerEnrollmentFence = (*ControllerEnrollmentSecretFence)(nil)

func NewControllerEnrollmentSecretFence(cfg ControllerEnrollmentSecretConfig) (*ControllerEnrollmentSecretFence, error) {
	intent := cfg.Intent
	issuer, err := ioriclient.NormalizeOrigin(intent.Issuer)
	if err != nil || issuer != intent.Issuer || !visibleASCII(intent.Audience, 512) || issuer == intent.Audience ||
		!dnsLabel.MatchString(cfg.Namespace) || !dnsSubdomain(cfg.SecretName) || !genesisUID(cfg.SecretUID) ||
		!dnsLabel.MatchString(intent.InstallationID) || !dnsLabel.MatchString(intent.KeyName) || intent.Attempt != "" ||
		!controllerEnrollmentAccountID.MatchString(intent.AccountID) || !controllerEnrollmentSAID.MatchString(intent.ServiceAccountID) ||
		!ownerhttp.ValidPeerURI(intent.PeerURI) {
		return nil, ErrInvalidConfig
	}
	endpoint, client, err := newPinnedKubernetesClient(cfg.KubernetesOrigin, cfg.RootCAs, cfg.Credential, cfg.RequestTimeout)
	if err != nil {
		return nil, err
	}
	endpoint.Path = "/api/v1/namespaces/" + cfg.Namespace + "/secrets/" + cfg.SecretName
	return &ControllerEnrollmentSecretFence{config: cfg, endpoint: endpoint, http: client}, nil
}

func (f *ControllerEnrollmentSecretFence) Close() { f.http.CloseIdleConnections() }

func (f *ControllerEnrollmentSecretFence) matchIntent(intent kanameauthority.ControllerEnrollmentIntent) bool {
	if !controllerEnrollmentAttempt.MatchString(intent.Attempt) {
		return false
	}
	intent.Attempt = ""
	return intent == f.config.Intent
}

// ClaimControllerCredential authorizes an Issue only after an exact readback
// of the same UID and attempt at a new resourceVersion. A caller must treat an
// unsuccessful claim as fenced, even if the attempted write may have committed.
func (f *ControllerEnrollmentSecretFence) ClaimControllerCredential(ctx context.Context, intent kanameauthority.ControllerEnrollmentIntent) error {
	if ctx == nil || !f.matchIntent(intent) {
		return ErrInvalidConfig
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempt != "" {
		return ErrControllerEnrollmentClaimed
	}
	secret, metadata, err := f.read(ctx)
	if err != nil {
		return err
	}
	defer clearControllerSecretData(secret.Data)
	if !controllerPending(secret, metadata, "") {
		return ErrControllerEnrollmentClaimed
	}
	f.attempt = intent.Attempt
	metadata.Annotations[controllerCredentialAttempt] = intent.Attempt
	if err := f.write(ctx, secret, metadata); err != nil {
		return err
	}
	after, note, err := f.read(ctx)
	defer clearControllerSecretData(after.Data)
	if err != nil || !controllerPending(after, note, intent.Attempt) || note.ResourceVersion == metadata.ResourceVersion {
		return ErrControllerEnrollmentUncertain
	}
	f.claimedVersion = note.ResourceVersion
	return nil
}

// PublishControllerCredential accepts proof of a prior write only if the
// entire immutable data and receipt match this process's confirmed claim. An
// ambiguous publication permits further readback and never another write.
func (f *ControllerEnrollmentSecretFence) PublishControllerCredential(ctx context.Context, intent kanameauthority.ControllerEnrollmentIntent,
	material kanameauthority.ControllerCredentialMaterial) error {
	if ctx == nil || !f.matchIntent(intent) {
		return ErrInvalidConfig
	}
	expected, err := controllerPublication(intent, material)
	if err != nil {
		return err
	}
	defer clearControllerSecretData(expected)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimedVersion == "" || f.attempt != intent.Attempt {
		return ErrControllerEnrollmentClaimed
	}
	secret, metadata, err := f.read(ctx)
	if err != nil {
		return ErrControllerEnrollmentUncertain
	}
	defer clearControllerSecretData(secret.Data)
	if f.publicationSent {
		return f.confirmPublication(secret, metadata, material.Profile.ClientID, expected)
	}
	if metadata.ResourceVersion != f.claimedVersion || !controllerPending(secret, metadata, intent.Attempt) {
		return ErrControllerEnrollmentUncertain
	}
	secret.Immutable, secret.Data = true, expected
	metadata.Labels[controllerCredentialReady] = "true"
	metadata.Annotations[controllerCredentialClientID] = material.Profile.ClientID
	f.publicationSent = true
	if err := f.write(ctx, secret, metadata); err != nil {
		return ErrControllerEnrollmentUncertain
	}
	after, note, err := f.read(ctx)
	defer clearControllerSecretData(after.Data)
	if err != nil {
		return ErrControllerEnrollmentUncertain
	}
	return f.confirmPublication(after, note, material.Profile.ClientID, expected)
}

// ReadReady is for an installer restart. It returns false without an error
// only when the seed has no claim. An outstanding claim requires recovery.
func (f *ControllerEnrollmentSecretFence) ReadReady(ctx context.Context) (ControllerEnrollmentReceipt, bool, error) {
	if ctx == nil {
		return ControllerEnrollmentReceipt{}, false, ErrInvalidConfig
	}
	secret, metadata, err := f.read(ctx)
	if err != nil {
		return ControllerEnrollmentReceipt{}, false, err
	}
	defer clearControllerSecretData(secret.Data)
	if controllerPending(secret, metadata, "") {
		return ControllerEnrollmentReceipt{}, false, nil
	}
	if controllerEnrollmentAttempt.MatchString(metadata.Annotations[controllerCredentialAttempt]) &&
		controllerPending(secret, metadata, metadata.Annotations[controllerCredentialAttempt]) {
		return ControllerEnrollmentReceipt{}, false, ErrControllerEnrollmentClaimed
	}
	if !secret.Immutable || metadata.Labels[controllerCredentialReady] != "true" ||
		!controllerEnrollmentAttempt.MatchString(metadata.Annotations[controllerCredentialAttempt]) {
		return ControllerEnrollmentReceipt{}, false, ErrInvalidResponse
	}
	receipt, err := readControllerReceipt(f.config.Intent, secret.Data)
	if err != nil || metadata.Annotations[controllerCredentialClientID] != receipt.Profile.ClientID {
		return ControllerEnrollmentReceipt{}, false, ErrInvalidResponse
	}
	return receipt, true, nil
}

func controllerPending(secret portalEnrollmentSecret, metadata portalEnrollmentMetadata, attempt string) bool {
	return !secret.Immutable && len(secret.Data) == 0 && metadata.Labels[controllerCredentialReady] == "false" &&
		metadata.Annotations[controllerCredentialAttempt] == attempt && metadata.Annotations[controllerCredentialClientID] == ""
}

func (f *ControllerEnrollmentSecretFence) confirmPublication(secret portalEnrollmentSecret, metadata portalEnrollmentMetadata,
	clientID string, expected map[string][]byte) error {
	if !secret.Immutable || metadata.ResourceVersion == f.claimedVersion || metadata.Labels[controllerCredentialReady] != "true" ||
		metadata.Annotations[controllerCredentialAttempt] != f.attempt || metadata.Annotations[controllerCredentialClientID] != clientID ||
		len(secret.Data) != len(expected) || !bytes.Equal(secret.Data[ControllerCredentialProfileKey], expected[ControllerCredentialProfileKey]) ||
		subtle.ConstantTimeCompare(secret.Data[ControllerCredentialPKCS8Key], expected[ControllerCredentialPKCS8Key]) != 1 {
		return ErrControllerEnrollmentUncertain
	}
	return nil
}

func (f *ControllerEnrollmentSecretFence) read(ctx context.Context) (portalEnrollmentSecret, portalEnrollmentMetadata, error) {
	var secret portalEnrollmentSecret
	var metadata portalEnrollmentMetadata
	ctx, cancel := context.WithTimeout(ctx, f.config.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, f.config.Credential)
	if err != nil {
		return secret, metadata, err
	}
	raw, _, err := readKubernetesJSON(ctx, f.http, f.endpoint, credential, controllerSecretMaxSize)
	if err != nil {
		return secret, metadata, err
	}
	defer clear(raw)
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil || json.Unmarshal(raw, &secret) != nil || json.Unmarshal(secret.Metadata, &metadata) != nil ||
		secret.APIVersion != "v1" || secret.Kind != "Secret" || secret.Type != "Opaque" ||
		metadata.Name != f.config.SecretName || metadata.Namespace != f.config.Namespace || metadata.UID != f.config.SecretUID ||
		metadata.DeletionTimestamp != nil || !validVersion(metadata.ResourceVersion) || !f.scopeMatches(metadata) {
		clearControllerSecretData(secret.Data)
		return portalEnrollmentSecret{}, portalEnrollmentMetadata{}, ErrInvalidResponse
	}
	return secret, metadata, nil
}

func (f *ControllerEnrollmentSecretFence) scopeMatches(metadata portalEnrollmentMetadata) bool {
	intent := f.config.Intent
	annotations := metadata.Annotations
	return metadata.Labels[controllerInstallation] == intent.InstallationID && annotations[controllerIssuer] == intent.Issuer &&
		annotations[controllerAudience] == intent.Audience && annotations[controllerCredentialPeer] == intent.PeerURI &&
		annotations[controllerCredentialAccount] == intent.AccountID && annotations[controllerCredentialSA] == intent.ServiceAccountID &&
		annotations[controllerCredentialKeyName] == intent.KeyName
}

func (f *ControllerEnrollmentSecretFence) write(ctx context.Context, secret portalEnrollmentSecret, metadata portalEnrollmentMetadata) error {
	var stored map[string]json.RawMessage
	if json.Unmarshal(secret.Metadata, &stored) != nil || stored == nil {
		return ErrInvalidResponse
	}
	labels, err := json.Marshal(metadata.Labels)
	if err != nil {
		return ErrInvalidResponse
	}
	annotations, err := json.Marshal(metadata.Annotations)
	if err != nil {
		return ErrInvalidResponse
	}
	// The original metadata retains the UID and resourceVersion. The API
	// rejects a replacement over a concurrent write or recreated object.
	stored["labels"], stored["annotations"] = labels, annotations
	secret.Metadata, err = json.Marshal(stored)
	if err != nil {
		return ErrInvalidResponse
	}
	body, err := json.Marshal(secret)
	defer clear(body)
	if err != nil || len(body) > controllerSecretMaxSize {
		return ErrInvalidResponse
	}
	ctx, cancel := context.WithTimeout(ctx, f.config.RequestTimeout)
	defer cancel()
	credential, err := readCredential(ctx, f.config.Credential)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, f.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return ErrInvalidConfig
	}
	request.GetBody = nil
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	f.http.CloseIdleConnections()
	response, err := f.http.Do(request)
	if err != nil {
		// The caller reconciles a lost response by a read of the same UID.
		return nil
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode < 500 {
		return ErrControllerEnrollmentUncertain
	}
	return nil
}

func controllerPublication(intent kanameauthority.ControllerEnrollmentIntent, material kanameauthority.ControllerCredentialMaterial) (map[string][]byte, error) {
	spki, valid := controllerPrivateKeySPKI(material.PrivateKey)
	if !valid || !controllerProfileMatches(intent, material.Profile) || !material.KeyExpiresAt.After(time.Now()) {
		return nil, ErrInvalidResponse
	}
	receipt := ControllerEnrollmentReceipt{Version: 1, InstallationID: intent.InstallationID, Profile: material.Profile,
		KeyExpiresAt: material.KeyExpiresAt.UTC(), SPKISHA256: spki}
	profile, err := json.Marshal(receipt)
	if err != nil {
		return nil, ErrInvalidResponse
	}
	return map[string][]byte{ControllerCredentialPKCS8Key: bytes.Clone(material.PrivateKey), ControllerCredentialProfileKey: profile}, nil
}

func readControllerReceipt(intent kanameauthority.ControllerEnrollmentIntent, data map[string][]byte) (ControllerEnrollmentReceipt, error) {
	receipt, err := DecodeControllerEnrollmentReceipt(data[ControllerCredentialProfileKey])
	if len(data) != 2 || err != nil || !receipt.KeyExpiresAt.After(time.Now()) ||
		receipt.InstallationID != intent.InstallationID || !controllerProfileMatches(intent, receipt.Profile) {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	spki, valid := controllerPrivateKeySPKI(data[ControllerCredentialPKCS8Key])
	if !valid || receipt.SPKISHA256 != spki {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	return receipt, nil
}

// DecodeControllerEnrollmentReceipt validates the public profile.json wire
// schema independently of Secret storage. Consumers apply the expiry and
// compare installation and authority coordinates with their trusted inputs.
func DecodeControllerEnrollmentReceipt(raw []byte) (ControllerEnrollmentReceipt, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	canonical, err := jcs.Transform(raw)
	var receipt ControllerEnrollmentReceipt
	if err != nil || json.Unmarshal(canonical, &receipt) != nil {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	profile := receipt.Profile
	issuer, err := ioriclient.NormalizeOrigin(profile.Issuer)
	if err != nil || issuer != profile.Issuer || !visibleASCII(profile.Audience, 512) || issuer == profile.Audience ||
		!ownerhttp.ValidPeerURI(profile.PeerURI) || !controllerEnrollmentAccountID.MatchString(profile.AccountID) ||
		!controllerEnrollmentSAID.MatchString(profile.ServiceAccountID) || !controllerEnrollmentClientID.MatchString(profile.ClientID) ||
		receipt.Version != 1 || !dnsLabel.MatchString(receipt.InstallationID) ||
		receipt.KeyExpiresAt.IsZero() || receipt.KeyExpiresAt.Location() != time.UTC {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	var pin [sha256.Size]byte
	if len(receipt.SPKISHA256) != hex.EncodedLen(len(pin)) {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	if _, err := hex.Decode(pin[:], []byte(receipt.SPKISHA256)); err != nil ||
		pin == ([sha256.Size]byte{}) || hex.EncodeToString(pin[:]) != receipt.SPKISHA256 {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	expected, err := json.Marshal(receipt)
	if err != nil {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	// Compare canonical JSON to reject unknown fields, case aliases and
	// alternate timestamp spellings while allowing whitespace and field order.
	expectedCanonical, err := jcs.Transform(expected)
	if err != nil || !bytes.Equal(canonical, expectedCanonical) {
		return ControllerEnrollmentReceipt{}, ErrInvalidResponse
	}
	return receipt, nil
}

func controllerProfileMatches(intent kanameauthority.ControllerEnrollmentIntent, profile kanameauthority.ControllerCredentialProfile) bool {
	return profile.Issuer == intent.Issuer && profile.Audience == intent.Audience && profile.PeerURI == intent.PeerURI &&
		profile.AccountID == intent.AccountID && profile.ServiceAccountID == intent.ServiceAccountID && controllerEnrollmentClientID.MatchString(profile.ClientID)
}

func controllerPrivateKeySPKI(raw []byte) (string, bool) {
	if len(raw) > 4096 || !bytes.HasPrefix(raw, []byte("-----BEGIN PRIVATE KEY-----")) {
		return "", false
	}
	block, rest := pem.Decode(raw)
	if block == nil {
		return "", false
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return "", false
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return "", false
	}
	digest := sha256.Sum256(spki)
	return hex.EncodeToString(digest[:]), true
}

func clearControllerSecretData(data map[string][]byte) {
	for _, value := range data {
		clear(value)
	}
}
