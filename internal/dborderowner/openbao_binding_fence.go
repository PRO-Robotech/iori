// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	maxOpenBaoBindingFenceLease = 30 * time.Second
	openBaoBindingMountReadPath = "sys/mounts/"
)

// OpenBaoBindingFenceEnrollment pins native facts for the exact installed
// role and policy. PolicyExpiresAt is zero for a policy with no expiration.
type OpenBaoBindingFenceEnrollment struct {
	Enrollment          OpenBaoBindingIssuerEnrollment `json:"enrollment"`
	PolicyVersion       int64                          `json:"policy_version"`
	PolicyExpiresAt     time.Time                      `json:"policy_expires_at"`
	TokenExplicitMaxTTL time.Duration                  `json:"token_explicit_max_ttl"`
}

// OpenBaoBindingFenceRequest binds the signed lease to an installation and
// Environment, the active OpenBao server key, namespace, KV mount and exact
// enrollment. A fresh challenge is generated for each verification.
type OpenBaoBindingFenceRequest struct {
	Challenge        [sha256.Size]byte             `json:"challenge"`
	Generation       string                        `json:"generation"`
	ServerSPKISHA256 [sha256.Size]byte             `json:"server_spki_sha256"`
	MountAccessor    string                        `json:"mount_accessor"`
	Enrollment       OpenBaoBindingFenceEnrollment `json:"enrollment"`
}

type OpenBaoBindingFenceLease struct {
	Request    OpenBaoBindingFenceRequest `json:"request"`
	IssuedAt   time.Time                  `json:"issued_at"`
	ValidUntil time.Time                  `json:"valid_until"`
}

type OpenBaoBindingSignedFenceLease struct {
	Lease     OpenBaoBindingFenceLease `json:"lease"`
	Signature []byte                   `json:"signature"`
}

// OpenBaoBindingFenceConfig combines native read credentials with the pinned
// key of an independent installation authority that controls configuration
// changes. The authority must stop signing when a generation is retired, and
// must keep the native mount, role and policy unchanged until every previously
// granted lease has ended. Rotation requires a new generation and new role and
// policy names. The reader's credential provider must also support the exact
// KV mount GET with its own short-lived read-only credential.
type OpenBaoBindingFenceConfig struct {
	Reader         OpenBaoBindingEnrollmentReaderConfig
	Generation     string
	MountAccessor  string
	LeasePublicKey ed25519.PublicKey
	Enrollments    []OpenBaoBindingFenceEnrollment
	// ReadLease obtains an on-demand lease from the installation authority.
	// IssuedAt and ValidUntil are in the reader's wall-clock time domain.
	ReadLease func(context.Context, OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error)
}

type OpenBaoBindingFence struct {
	reader           *OpenBaoBindingEnrollmentReader
	generation       string
	serverSPKISHA256 [sha256.Size]byte
	mountAccessor    string
	leasePublicKey   ed25519.PublicKey
	enrollments      map[OpenBaoBindingIssuerEnrollment]OpenBaoBindingFenceEnrollment
	readLease        func(context.Context, OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error)
}

func NewOpenBaoBindingFence(cfg OpenBaoBindingFenceConfig) (*OpenBaoBindingFence, error) {
	if !jwsv1.ValidJTI(cfg.Generation) || !openBaoBindingIssuerName.MatchString(cfg.MountAccessor) ||
		len(cfg.LeasePublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.LeasePublicKey, make([]byte, ed25519.PublicKeySize)) ||
		len(cfg.Enrollments) != len(cfg.Reader.Enrollments) || cfg.ReadLease == nil {
		return nil, ErrInvalid
	}
	reader, err := NewOpenBaoBindingEnrollmentReader(cfg.Reader)
	if err != nil {
		return nil, err
	}
	enrollments := make(map[OpenBaoBindingIssuerEnrollment]OpenBaoBindingFenceEnrollment, len(cfg.Enrollments))
	for _, pinned := range cfg.Enrollments {
		entry := pinned.Enrollment
		expected, enrolled := reader.bindings[entry.Read]
		_, duplicate := enrollments[entry]
		ttl := pinned.TokenExplicitMaxTTL
		if !enrolled || expected != entry || duplicate || pinned.PolicyVersion < 0 ||
			ttl < time.Second || ttl > maxOpenBaoMetadataTokenTTL || ttl%time.Second != 0 {
			return nil, ErrInvalid
		}
		pinned.PolicyExpiresAt = pinned.PolicyExpiresAt.UTC()
		enrollments[entry] = pinned
	}
	return &OpenBaoBindingFence{
		reader: reader, generation: cfg.Generation, serverSPKISHA256: cfg.Reader.ServerSPKISHA256,
		mountAccessor: cfg.MountAccessor, leasePublicKey: bytes.Clone(cfg.LeasePublicKey),
		enrollments: enrollments, readLease: cfg.ReadLease,
	}, nil
}

// OpenBaoBindingFenceLeaseProofBody is the exact domain-separated signing
// message. Sign only after enforcing the installation's configuration fence.
// Native readback and policy CAS alone do not establish that fence.
func OpenBaoBindingFenceLeaseProofBody(lease OpenBaoBindingFenceLease) ([]byte, error) {
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	expiry := lease.Request.Enrollment.PolicyExpiresAt
	lease.Request.Enrollment.PolicyExpiresAt = expiry.UTC()
	body, err := json.Marshal(lease)
	if err != nil || len(body) > maxOpenBaoMetadataBody {
		return nil, ErrInvalid
	}
	return append([]byte("iori/database/openbao/metadata-enrollment-fence/v1\x00"), body...), nil
}

// VerifyEnrollment confirms a fresh signed lease against the pinned
// installation and live native metadata. The result is bounded by the
// authority's lease and can be used as OpenBaoBindingIssuerConfig.VerifyEnrollment.
func (f *OpenBaoBindingFence) VerifyEnrollment(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (time.Time, error) {
	if f == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, ErrUnavailable
	}
	pinned, enrolled := f.enrollments[entry]
	if !enrolled {
		return time.Time{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, f.reader.timeout)
	defer cancel()
	request := OpenBaoBindingFenceRequest{
		Generation: f.generation, ServerSPKISHA256: f.serverSPKISHA256, MountAccessor: f.mountAccessor, Enrollment: pinned,
	}
	if _, err := rand.Read(request.Challenge[:]); err != nil {
		return time.Time{}, ErrUnavailable
	}
	started := time.Now().UTC()
	signed, err := f.readLease(ctx, request)
	now := time.Now().UTC()
	lease := signed.Lease
	lease.Request.Enrollment.PolicyExpiresAt = lease.Request.Enrollment.PolicyExpiresAt.UTC()
	if err != nil || ctx.Err() != nil || lease.Request != request || lease.IssuedAt.Before(started) || lease.IssuedAt.After(now) ||
		!now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) ||
		(!pinned.PolicyExpiresAt.IsZero() && lease.ValidUntil.After(pinned.PolicyExpiresAt)) {
		return time.Time{}, ErrUnavailable
	}
	body, err := OpenBaoBindingFenceLeaseProofBody(lease)
	if err != nil || !ed25519.Verify(f.leasePublicKey, body, signed.Signature) {
		return time.Time{}, ErrUnavailable
	}
	ctx, cancelLease := context.WithDeadline(ctx, lease.ValidUntil)
	defer cancelLease()
	if !f.confirmNative(ctx, pinned) || ctx.Err() != nil || !time.Now().Before(lease.ValidUntil) {
		return time.Time{}, ErrUnavailable
	}
	return lease.ValidUntil.UTC(), nil
}

func (f *OpenBaoBindingFence) confirmNative(ctx context.Context, pinned OpenBaoBindingFenceEnrollment) bool {
	// Keep credential separation local to the attempt. The shared reader and
	// its immutable enrollment map are safe for concurrent verifications.
	reader := *f.reader
	used := make(map[[sha256.Size]byte]bool, 3)
	reader.credential = func(ctx context.Context, entry OpenBaoBindingIssuerEnrollment, path string) (OpenBaoBindingEnrollmentCredential, error) {
		started := time.Now()
		credential, err := f.reader.credential(ctx, entry, path)
		token := sha256.Sum256([]byte(credential.Token))
		if err != nil || used[token] || credential.ExpiresAt.After(started.Add(maxOpenBaoMetadataTokenTTL)) {
			return OpenBaoBindingEnrollmentCredential{}, ErrUnavailable
		}
		used[token] = true
		return credential, nil
	}
	entry := pinned.Enrollment
	started := time.Now()
	facts, err := reader.ReadRolePolicy(ctx, entry)
	if err != nil || facts.Enrollment != entry || facts.ObservedAt.Before(started) || facts.ObservedAt.After(time.Now()) ||
		facts.PolicyVersion != pinned.PolicyVersion || !facts.PolicyExpiresAt.Equal(pinned.PolicyExpiresAt) ||
		facts.TokenExplicitMaxTTL != pinned.TokenExplicitMaxTTL {
		return false
	}
	credential, ok := reader.readCredential(ctx, entry, openBaoBindingMountReadPath+entry.Read.Vault.KVMount)
	if !ok {
		return false
	}
	mount := reader.readNative(ctx, credential, "system")
	options, _ := mount["options"].(map[string]any)
	return mount["accessor"] == f.mountAccessor && mount["type"] == "kv" && options["version"] == "2"
}
