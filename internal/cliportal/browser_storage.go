// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

// BrowserSessionStoragePath is the private, Gateway-authenticated Iori API route.
const BrowserSessionStoragePath = "/internal/iori/v1/browser-sessions"

const (
	browserStorageScopeHeader = "Iori-Browser-Session-Scope"
	browserStorageBodyLimit   = (maxSealedSessionSize*4+2)/3 + 4096
	maxBrowserSessionKeys     = 16
)

const (
	browserStorageClock  = "clock"
	browserStorageCreate = "create"
	browserStorageRead   = "read"
	browserStorageWrite  = "write"
	browserStorageDelete = "delete"
)

var errBrowserStorageConflict = errors.New("browser session storage conflict")

func browserStorageScope(config SessionConfig, binding PostgresSessionBinding) ([sha256.Size]byte, error) {
	for _, origin := range config.APIOrigins {
		if config.PortalOrigin == origin {
			return [sha256.Size]byte{}, errors.New("Gateway browser requires a distinct portal origin")
		}
	}
	configured, err := (sessionScope{
		InstallationID: binding.InstallationID, Configuration: config, Issuer: binding.Issuer,
		Audience: binding.Audience, ClientID: binding.ClientID,
	}).digest()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte("iori-gateway-browser-storage-v1\x00"), configured[:]...)), nil
}

type browserStorageRequest struct {
	Operation string                `json:"operation"`
	Lookup    *browserStorageLookup `json:"lookup,omitempty"`
	Record    *browserStorageRecord `json:"record,omitempty"`
	Expected  int64                 `json:"expected,omitempty"`
	Peer      []byte                `json:"peer,omitempty"`
	PeerRing  [][]byte              `json:"peerRing,omitempty"`
}

type browserStorageLookup struct {
	Index sessionIndex `json:"index"`
	Hash  []byte       `json:"hash"`
}

type browserStorageRecord struct {
	ID       []byte    `json:"idHash"`
	OAuth    []byte    `json:"oauthHash,omitempty"`
	Revision []byte    `json:"browserHash"`
	Expires  time.Time `json:"expires"`
	Version  int64     `json:"version"`
	Sealed   []byte    `json:"sealed"`
}

type browserStorageResponse struct {
	Time   time.Time             `json:"time"`
	Record *browserStorageRecord `json:"record,omitempty"`
}

func (r browserStorageRecord) row() sessionRow {
	return sessionRow{id: r.ID, oauth: r.OAuth, revision: r.Revision, expires: r.Expires.UTC(), version: r.Version}
}

func newBrowserStorageRecord(row sessionRow, sealed []byte) *browserStorageRecord {
	return &browserStorageRecord{ID: row.id, OAuth: row.oauth, Revision: row.revision, Expires: row.expires, Version: row.version, Sealed: sealed}
}

func (r *browserStorageRecord) valid() bool {
	return r != nil && len(r.ID) == sha256.Size && len(r.Revision) == sha256.Size &&
		(r.OAuth == nil || len(r.OAuth) == sha256.Size) && r.Version > 0 &&
		!r.Expires.IsZero() && r.Expires.Nanosecond()%1000 == 0 && len(r.Sealed) >= 32 && len(r.Sealed) <= maxSealedSessionSize
}

func (r browserStorageRecord) matches(lookup browserStorageLookup) bool {
	indexes := [...][]byte{r.ID, r.OAuth, r.Revision}
	return lookup.Index <= sessionByRevision && bytes.Equal(indexes[lookup.Index], lookup.Hash)
}

func (r browserStorageRequest) valid() bool {
	hasQuota := len(r.Peer) != 0 || len(r.PeerRing) != 0
	validLookup := r.Lookup != nil && r.Lookup.Index <= sessionByRevision && len(r.Lookup.Hash) == sha256.Size
	idLookup := validLookup && r.Lookup.Index == sessionByID
	switch r.Operation {
	case browserStorageClock:
		return r.Lookup == nil && r.Record == nil && r.Expected == 0 && !hasQuota
	case browserStorageCreate:
		return r.Lookup == nil && r.Expected == 0 && r.Record.valid() && r.Record.Version == 1 && len(r.Record.OAuth) == sha256.Size && r.validQuota()
	case browserStorageRead:
		return validLookup && r.Record == nil && r.Expected == 0 && !hasQuota
	case browserStorageWrite:
		return idLookup && r.Expected > 0 && r.Expected < math.MaxInt64 && !hasQuota &&
			r.Record.valid() && r.Record.Version == r.Expected+1 && r.Record.matches(*r.Lookup)
	case browserStorageDelete:
		return idLookup && r.Record == nil && r.Expected > 0 && !hasQuota
	default:
		return false
	}
}

func (r browserStorageRequest) validQuota() bool {
	if len(r.Peer) != sha256.Size || len(r.PeerRing) == 0 || len(r.PeerRing) > maxBrowserSessionKeys {
		return false
	}
	var hasActive bool
	for _, digest := range r.PeerRing {
		if len(digest) != sha256.Size {
			return false
		}
		hasActive = hasActive || bytes.Equal(r.Peer, digest)
	}
	return hasActive
}

func decodeBrowserStorageJSON(r io.Reader, value any) error {
	// This is a private, versioned wire format emitted by the same Go types
	// on both ends. Reject case aliases, duplicates, unknown fields and nulls.
	raw, err := io.ReadAll(io.LimitReader(r, browserStorageBodyLimit+1))
	if err != nil || len(raw) > browserStorageBodyLimit || json.Unmarshal(raw, value) != nil {
		return ErrInvalidSessionRequest
	}
	expected, err := json.Marshal(value)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), expected) {
		return ErrInvalidSessionRequest
	}
	return nil
}

type browserStorageBackend interface {
	execute(context.Context, browserStorageRequest) (browserStorageResponse, error)
}
