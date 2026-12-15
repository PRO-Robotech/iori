// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	sealedSessionVersion = 1
	maxSealedSessionSize = 48 << 10
)

// sessionScope is fixed across replicas of one configured Kaname client.
type sessionScope struct {
	InstallationID string
	Configuration  SessionConfig
	Issuer         string
	Audience       string
	ClientID       string
}

func (s sessionScope) digest() ([sha256.Size]byte, error) {
	if !jwsv1.ValidID(s.InstallationID) || !isCanonicalHTTPSOrigin(s.Issuer) || !jwsv1.ValidID(s.ClientID) ||
		len(s.Audience) == 0 || len(s.Audience) > 512 || strings.ContainsFunc(s.Audience, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return [sha256.Size]byte{}, errors.New("durable CLI sessions require an exact installation, issuer, audience and client")
	}
	if _, err := newSessionStore(s.Configuration, nil); err != nil {
		return [sha256.Size]byte{}, err
	}
	// The configured allowlists are sets. Replicas may receive them in a different order.
	for _, values := range []*[]string{&s.Configuration.APIOrigins, &s.Configuration.AllowedACRs} {
		canonical := append([]string{}, (*values)...)
		slices.Sort(canonical)
		*values = slices.Compact(canonical)
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return [sha256.Size]byte{}, errors.New("could not encode durable CLI session scope")
	}
	return sha256.Sum256(append([]byte("iori-cli-session-scope-v1\x00"), encoded...)), nil
}

// Use a dedicated versioned AES-256-GCM key ring, with a fresh random nonce on
// every persist. Readers can retain old key IDs until their sessions expire.
type sessionKeys struct {
	active   string
	ciphers  map[string]cipher.AEAD
	peerKeys map[string][sha256.Size]byte
}

func newSessionKeys(active string, secrets map[string][]byte) (*sessionKeys, error) {
	keys := &sessionKeys{active: active, ciphers: make(map[string]cipher.AEAD, len(secrets)), peerKeys: make(map[string][sha256.Size]byte, len(secrets))}
	for id, secret := range secrets {
		if len(id) > 64 || !jwsv1.ValidID(id) || len(secret) != 32 {
			return nil, errors.New("invalid durable CLI session key configuration")
		}
		block, err := aes.NewCipher(secret)
		if err != nil {
			return nil, err
		}
		key, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		keys.ciphers[id] = key
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("iori-cli-session-peer-quota-v1"))
		keys.peerKeys[id] = [sha256.Size]byte(mac.Sum(nil))
	}
	if keys.ciphers[active] == nil {
		return nil, errors.New("active durable CLI session key is missing")
	}
	return keys, nil
}

func (k *sessionKeys) peerDigests(scope [sha256.Size]byte, peer netip.Addr) (active []byte, readable [][]byte) {
	for id, key := range k.peerKeys {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(scope[:])
		_, _ = mac.Write(peer.Unmap().AsSlice())
		digest := mac.Sum(nil)
		if id == k.active {
			active = digest
		}
		readable = append(readable, digest)
	}
	return active, readable
}

type sessionRow struct {
	id       []byte
	oauth    []byte
	revision []byte
	expires  time.Time
	version  int64
}

func describeSession(entry *session, version int64) (sessionRow, error) {
	if entry == nil || !isSessionToken(entry.id) || version <= 0 || entry.expiresAt.IsZero() || entry.phase > viewingRevision ||
		len(entry.credential.AccessToken) > maxGrantSize {
		return sessionRow{}, ErrSessionUnavailable
	}
	row := sessionRow{id: sessionLookupDigest(sessionByID, entry.id), expires: entry.deadline().UTC().Truncate(time.Microsecond), version: version}
	oauth, browser := entry.lookupTokens()
	if entry.phase == waitingOAuth {
		if !isSessionToken(oauth) || !isSessionToken(entry.oauthVerifier) || !isSessionToken(entry.browserID) {
			return sessionRow{}, ErrSessionUnavailable
		}
		row.oauth = sessionLookupDigest(sessionByOAuth, oauth)
	}
	if entry.revisionURL != "" {
		if !isSessionToken(browser) {
			return sessionRow{}, ErrSessionUnavailable
		}
		row.revision = sessionLookupDigest(sessionByRevision, browser)
	}
	return row, nil
}

func (r sessionRow) associatedData(scope [sha256.Size]byte, envelope []byte) []byte {
	data := append([]byte("iori-cli-session-row-v1\x00"), scope[:]...)
	data = append(data, r.id...)
	for _, lookup := range [][]byte{r.oauth, r.revision} {
		data = append(data, byte(len(lookup)))
		data = append(data, lookup...)
	}
	data = binary.BigEndian.AppendUint64(data, uint64(r.expires.UnixMicro()))
	data = binary.BigEndian.AppendUint64(data, uint64(r.version))
	return append(data, envelope...)
}

// sealedSessionPayload maps the process state to the encrypted database format.
// SessionCredential deliberately omits its access token when marshaled anywhere else.
type sealedSessionPayload struct {
	ID                string
	Request           SessionRequest
	UserCode          string
	ExpiresAt         time.Time
	Phase             phase
	VerificationUntil time.Time
	BrowserID         string
	OAuthState        string
	OAuthVerifier     string
	OAuthExchange     uint8
	CSRF              string
	AccessToken       string
	Credential        SessionCredential
	CodeDigest        [sha256.Size]byte
	CodeExpiresAt     time.Time
	BadProofs         int
	RevisionURL       string
}

func (k *sessionKeys) seal(scope [sha256.Size]byte, row sessionRow, entry *session) ([]byte, error) {
	payload, err := json.Marshal(sealedSessionPayload{
		ID: entry.id, Request: entry.request, UserCode: entry.userCode, ExpiresAt: entry.expiresAt, Phase: entry.phase, VerificationUntil: entry.verificationUntil,
		BrowserID: entry.browserID, OAuthState: entry.oauthState, OAuthVerifier: entry.oauthVerifier, OAuthExchange: entry.oauthExchange,
		CSRF: entry.csrf, AccessToken: entry.credential.AccessToken, Credential: entry.credential,
		CodeDigest: entry.codeDigest, CodeExpiresAt: entry.codeExpiresAt, BadProofs: entry.badProofs, RevisionURL: entry.revisionURL,
	})
	defer clear(payload)
	if err != nil {
		return nil, ErrSessionUnavailable
	}
	prefix := append([]byte{sealedSessionVersion, byte(len(k.active))}, k.active...)
	key := k.ciphers[k.active]
	if len(prefix)+key.Overhead()+len(payload) > maxSealedSessionSize {
		return nil, ErrSessionUnavailable
	}
	return key.Seal(prefix, nil, payload, row.associatedData(scope, prefix)), nil
}

func (k *sessionKeys) open(scope [sha256.Size]byte, row sessionRow, sealed []byte) (*session, error) {
	if len(sealed) < 3 || len(sealed) > maxSealedSessionSize || sealed[0] != sealedSessionVersion ||
		sealed[1] == 0 || len(sealed) <= 2+int(sealed[1]) {
		return nil, ErrSessionUnavailable
	}
	prefix := sealed[:2+int(sealed[1])]
	key := k.ciphers[string(prefix[2:])]
	if key == nil {
		return nil, ErrSessionUnavailable
	}
	plain, err := key.Open(nil, nil, sealed[len(prefix):], row.associatedData(scope, prefix))
	defer clear(plain)
	if err != nil {
		return nil, ErrSessionUnavailable
	}
	var payload sealedSessionPayload
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return nil, ErrSessionUnavailable
	}
	entry := &session{
		id: payload.ID, request: payload.Request, userCode: payload.UserCode, expiresAt: payload.ExpiresAt, phase: payload.Phase, verificationUntil: payload.VerificationUntil,
		browserID: payload.BrowserID, oauthState: payload.OAuthState, oauthVerifier: payload.OAuthVerifier, oauthExchange: payload.OAuthExchange,
		csrf: payload.CSRF, credential: payload.Credential, codeDigest: payload.CodeDigest, codeExpiresAt: payload.CodeExpiresAt,
		badProofs: payload.BadProofs, revisionURL: payload.RevisionURL,
	}
	entry.credential.AccessToken = payload.AccessToken
	decoded, err := describeSession(entry, row.version)
	if err != nil || !bytes.Equal(decoded.id, row.id) || !bytes.Equal(decoded.oauth, row.oauth) ||
		!bytes.Equal(decoded.revision, row.revision) || !decoded.expires.Equal(row.expires) {
		return nil, ErrSessionUnavailable
	}
	return entry, nil
}
