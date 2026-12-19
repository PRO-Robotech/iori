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
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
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
	NamespaceID      string                        `json:"namespace_id,omitempty"`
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
// must keep the native namespace, mount, role and policy unchanged until every previously
// granted lease has ended. Rotation requires a new generation and new role and
// policy names. The reader's credential provider must also support the exact
// KV mount GET with its own short-lived read-only credential.
type OpenBaoBindingFenceConfig struct {
	Reader            OpenBaoBindingEnrollmentReaderConfig
	EnvironmentScoped bool
	Generation        string
	MountAccessor     string
	LeasePublicKey    ed25519.PublicKey
	Enrollments       []OpenBaoBindingFenceEnrollment
	// ReadLease obtains an on-demand lease from the installation authority.
	// IssuedAt and ValidUntil are in the reader's wall-clock time domain.
	ReadLease func(context.Context, OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error)
}

type OpenBaoBindingFence struct {
	reader            *OpenBaoBindingEnrollmentReader
	environmentScoped bool
	generation        string
	serverSPKISHA256  [sha256.Size]byte
	mountAccessor     string
	leasePublicKey    ed25519.PublicKey
	enrollments       map[OpenBaoBindingIssuerEnrollment]OpenBaoBindingFenceEnrollment
	readLease         func(context.Context, OpenBaoBindingFenceRequest) (OpenBaoBindingSignedFenceLease, error)
}

func NewOpenBaoBindingFence(cfg OpenBaoBindingFenceConfig) (*OpenBaoBindingFence, error) {
	if !jwsv1.ValidJTI(cfg.Generation) || !openBaoBindingIssuerName.MatchString(cfg.MountAccessor) ||
		(cfg.EnvironmentScoped && (cfg.Reader.Vault.Namespace != cfg.Reader.Scope.openBaoNamespace() ||
			!strings.HasPrefix(cfg.MountAccessor, "kv_") || cfg.MountAccessor == "kv_")) ||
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
		reader: reader, environmentScoped: cfg.EnvironmentScoped, generation: cfg.Generation, serverSPKISHA256: cfg.Reader.ServerSPKISHA256,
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
	if f == nil || f.environmentScoped {
		return time.Time{}, ErrUnavailable
	}
	evidence, err := f.verifyReadEnrollment(ctx, entry)
	return evidence.ValidUntil, err
}

// VerifyReadEnrollment authenticates the current Environment incarnation
// and the exact metadata read. The lease authorizes that native namespace ID,
// and readback compares it and the mount before any read token is issued.
func (f *OpenBaoBindingFence) VerifyReadEnrollment(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingReadEvidence, error) {
	if f == nil || !f.environmentScoped {
		return OpenBaoBindingReadEvidence{}, ErrUnavailable
	}
	return f.verifyReadEnrollment(ctx, entry)
}

func (f *OpenBaoBindingFence) verifyReadEnrollment(ctx context.Context, entry OpenBaoBindingIssuerEnrollment) (OpenBaoBindingReadEvidence, error) {
	var none OpenBaoBindingReadEvidence
	if ctx == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	pinned, enrolled := f.enrollments[entry]
	if !enrolled {
		return none, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, f.reader.timeout)
	defer cancel()
	request := OpenBaoBindingFenceRequest{
		Generation: f.generation, ServerSPKISHA256: f.serverSPKISHA256, MountAccessor: f.mountAccessor, Enrollment: pinned,
	}
	reader := f.attemptReader()
	if f.environmentScoped {
		namespaceID, generation := readOpenBaoBindingNamespace(ctx, &reader, entry)
		if generation != request.Generation {
			return none, ErrUnavailable
		}
		request.NamespaceID = namespaceID
	}
	if _, err := rand.Read(request.Challenge[:]); err != nil {
		return none, ErrUnavailable
	}
	started := time.Now().UTC()
	signed, err := f.readLease(ctx, request)
	now := time.Now().UTC()
	lease := signed.Lease
	lease.Request.Enrollment.PolicyExpiresAt = lease.Request.Enrollment.PolicyExpiresAt.UTC()
	if err != nil || ctx.Err() != nil || lease.Request != request || lease.IssuedAt.Before(started) || lease.IssuedAt.After(now) ||
		!now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) ||
		(!pinned.PolicyExpiresAt.IsZero() && lease.ValidUntil.After(pinned.PolicyExpiresAt)) {
		return none, ErrUnavailable
	}
	body, err := OpenBaoBindingFenceLeaseProofBody(lease)
	if err != nil || !ed25519.Verify(f.leasePublicKey, body, signed.Signature) {
		return none, ErrUnavailable
	}
	ctx, cancelLease := context.WithDeadline(ctx, lease.ValidUntil)
	defer cancelLease()
	mountAccessor := f.confirmNative(ctx, &reader, pinned)
	if mountAccessor == "" {
		return none, ErrUnavailable
	}
	var enrollment databaseidentity.OpenBaoEnrollment
	if f.environmentScoped {
		namespaceID, generation := readOpenBaoBindingNamespace(ctx, &reader, entry)
		enrollment = databaseidentity.OpenBaoEnrollment{Generation: generation, NamespaceID: namespaceID, MountAccessor: mountAccessor}
		if generation != request.Generation || namespaceID != request.NamespaceID ||
			!validOpenBaoEnrollment(entry.Read.Scope, entry.Read.Vault, true, enrollment) {
			return none, ErrUnavailable
		}
	}
	measuredAt := time.Now().UTC()
	if ctx.Err() != nil || !measuredAt.Before(lease.ValidUntil) {
		return none, ErrUnavailable
	}
	return OpenBaoBindingReadEvidence{Read: entry.Read, Enrollment: enrollment, MeasuredAt: measuredAt,
		ValidUntil: lease.ValidUntil.UTC(), TokenExplicitMaxTTL: pinned.TokenExplicitMaxTTL}, nil
}

func (f *OpenBaoBindingFence) attemptReader() OpenBaoBindingEnrollmentReader {
	// Keep credential separation local to the attempt. The shared reader and
	// its immutable enrollment map are safe for concurrent verifications.
	reader := *f.reader
	used := make(map[[sha256.Size]byte]bool, 5)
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
	return reader
}

func (f *OpenBaoBindingFence) confirmNative(ctx context.Context, reader *OpenBaoBindingEnrollmentReader, pinned OpenBaoBindingFenceEnrollment) string {
	entry := pinned.Enrollment
	started := time.Now()
	facts, err := reader.ReadRolePolicy(ctx, entry)
	if err != nil || facts.Enrollment != entry || facts.ObservedAt.Before(started) || facts.ObservedAt.After(time.Now()) ||
		facts.PolicyVersion != pinned.PolicyVersion || !facts.PolicyExpiresAt.Equal(pinned.PolicyExpiresAt) ||
		facts.TokenExplicitMaxTTL != pinned.TokenExplicitMaxTTL {
		return ""
	}
	credential, ok := reader.readCredential(ctx, entry, openBaoBindingMountReadPath+entry.Read.Vault.KVMount, entry.Read.Vault)
	if !ok {
		return ""
	}
	mount := reader.readNative(ctx, credential, "system")
	options, _ := mount["options"].(map[string]any)
	accessor, _ := mount["accessor"].(string)
	if accessor != f.mountAccessor || mount["type"] != "kv" || options["version"] != "2" ||
		(f.environmentScoped && mount["local"] != false) {
		return ""
	}
	return accessor
}

func readOpenBaoBindingNamespace(ctx context.Context, reader *OpenBaoBindingEnrollmentReader, entry OpenBaoBindingIssuerEnrollment) (id, generation string) {
	const parent = databaseidentity.OpenBaoParentNamespace
	vault := entry.Read.Vault
	namespace := vault.Namespace
	child, ok := strings.CutPrefix(namespace, parent+"/")
	if !ok || namespace != entry.Read.Scope.openBaoNamespace() {
		return "", ""
	}
	vault.Namespace = parent
	credential, ok := reader.readCredential(ctx, entry, "sys/namespaces/"+child, vault)
	if !ok {
		return "", ""
	}
	native := reader.readNative(ctx, credential, "system")
	id, _ = native["id"].(string)
	metadata, _ := native["custom_metadata"].(map[string]any)
	generation, _ = metadata["iori_database_generation"].(string)
	if native["path"] != namespace+"/" || native["locked"] != false || native["tainted"] != false ||
		id == "root" || !jwsv1.ValidID(id) || !jwsv1.ValidJTI(generation) {
		return "", ""
	}
	return id, generation
}
