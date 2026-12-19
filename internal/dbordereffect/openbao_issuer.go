// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoBindingIssuerConfig enrolls one signer and audit source for an
// exact binding scope. Mint independently authenticates the native role,
// access policy, token accessor, and correlation hash.
type OpenBaoBindingIssuerConfig struct {
	Scope             dborderowner.Scope
	Audit             OpenBaoAuditSource
	VaultPathPrefix   string
	EnvironmentScoped bool
	Generation        string
	Identity          OpenBaoBrokerIdentity
	FingerprintKeyID  string
	SigningKey        ed25519.PrivateKey
	ExpectedBinding   func(dborderowner.Key) (dborderowner.Binding, error)
	Mint              func(context.Context, OpenBaoBindingClaim) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error)
	Fence             *dborderowner.EffectFence
}

type bindingIssuanceJournal interface {
	ClaimBindingIssuePermit(context.Context, dborderowner.EffectPermit, dborderowner.EffectRequest, []byte) error
	RecordBindingIssuance(context.Context, dborderowner.BindingIssuance, []byte) (dborderowner.BindingIssuance, error)
	FindBindingIssuance(context.Context, dborderowner.EffectOrder, string) (dborderowner.BindingIssuance, error)
}

// OpenBaoBindingIssuer releases tokens only after their signed native
// issuance evidence has been committed with WAL confirmation.
type OpenBaoBindingIssuer struct {
	cfg         OpenBaoBindingIssuerConfig
	journal     bindingIssuanceJournal
	describer   OpenBaoBroker
	auditDigest string
}

func NewOpenBaoBindingIssuer(cfg OpenBaoBindingIssuerConfig) (*OpenBaoBindingIssuer, error) {
	if cfg.Fence == nil {
		return nil, dborderowner.ErrInvalid
	}
	return newOpenBaoBindingIssuer(cfg, cfg.Fence)
}

func newOpenBaoBindingIssuer(cfg OpenBaoBindingIssuerConfig, journal bindingIssuanceJournal) (*OpenBaoBindingIssuer, error) {
	vault := cfg.Audit.Vault
	if !validOpenBaoBindingAudit(cfg.Audit) || !validBindingScope(cfg.Scope) || !jwsv1.ValidID(cfg.FingerprintKeyID) ||
		(cfg.EnvironmentScoped && !matchesOpenBaoEnrollment(cfg.Scope, cfg.Audit, true, openBaoScopedEnrollment(cfg.Audit, cfg.Generation))) ||
		!openBaoBrokerPrincipal.MatchString(cfg.Identity.Principal) || !jwsv1.ValidJTI(cfg.Identity.UID) ||
		cfg.ExpectedBinding == nil || cfg.Mint == nil || journal == nil || !validIssuanceSigningKey(cfg.SigningKey) {
		return nil, dborderowner.ErrInvalid
	}
	prefix := vault.KVMount + "/data/"
	probedPath := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if !strings.HasPrefix(cfg.VaultPathPrefix, prefix) || len(cfg.VaultPathPrefix) <= len(prefix) || !validBindingCoordinate(vault, probedPath) {
		return nil, dborderowner.ErrInvalid
	}
	cfg.SigningKey = bytes.Clone(cfg.SigningKey)
	describer := OpenBaoBroker{config: OpenBaoBrokerConfig{Scope: cfg.Scope, Vault: vault, VaultPathPrefix: cfg.VaultPathPrefix,
		Identity: cfg.Identity, FingerprintKeyID: cfg.FingerprintKeyID, ExpectedBinding: cfg.ExpectedBinding}}
	return &OpenBaoBindingIssuer{cfg: cfg, journal: journal, describer: describer, auditDigest: openBaoAuditSourceDigest(cfg.Audit)}, nil
}

// IssueCredential can be installed directly in the broker. The issuer and
// effect fence recheck authorization before the physical write separately.
func (i *OpenBaoBindingIssuer) IssueCredential(ctx context.Context, claim OpenBaoBindingClaim, signed SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
	permit := signed.Permit
	now := time.Now().UTC()
	if !i.matchesClaim(claim) || permit.Intent != claim.Request.Intent || permit.RequestID != claim.Request.RequestID ||
		!jwsv1.ValidJTI(permit.ID) || len(signed.Proof) == 0 || len(signed.Proof) > maxProofSize ||
		!permit.ExpiresAt.After(now) || !permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond)) {
		return OpenBaoBindingCredential{}, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, permit.ExpiresAt)
	defer cancel()
	proof := bytes.Clone(signed.Proof)
	defer clear(proof)
	if err := i.journal.ClaimBindingIssuePermit(ctx, permit, claim.Request, proof); err != nil || ctx.Err() != nil {
		return OpenBaoBindingCredential{}, bindingPortError(err)
	}
	started := time.Now().UTC().Truncate(time.Microsecond)
	credential, issuance, err := i.cfg.Mint(ctx, claim)
	issuedAt, expiresAt := issuance.IssuedAt.UTC().Truncate(time.Microsecond), issuance.ExpiresAt.UTC().Truncate(time.Microsecond)
	if err != nil || ctx.Err() != nil || credential.Claim != claim || !credential.ExpiresAt.Equal(issuance.ExpiresAt) ||
		issuance.Query != (OpenBaoBindingIssuanceQuery{Source: i.cfg.Audit, Claim: claim}) ||
		!i.matchesEnrollment(issuance.Enrollment) ||
		issuance.PermitID != "" || issuance.PermitProofDigest != "" || !auditHMAC(issuance.AccessorHash) || !auditHMAC(issuance.CorrelationHash) ||
		issuedAt.Before(started) || issuedAt.After(time.Now()) || !expiresAt.After(time.Now()) ||
		expiresAt.After(issuedAt.Add(maxOpenBaoBindingTTL)) || expiresAt.After(permit.ExpiresAt) ||
		len(credential.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(credential.Token) {
		return OpenBaoBindingCredential{}, bindingPortError(err)
	}
	ctx, cancelLease := context.WithDeadline(ctx, expiresAt)
	defer cancelLease()
	record := dborderowner.BindingIssuance{Intent: permit.Intent, RequestID: permit.RequestID, PermitID: permit.ID,
		PermitProofDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(proof)), SourceDigest: i.auditDigest,
		AccessorHash: issuance.AccessorHash, CorrelationHash: issuance.CorrelationHash, IssuedAt: issuedAt, ExpiresAt: expiresAt,
		Enrollment: issuance.Enrollment}
	proofBody, err := bindingIssuanceProofBody(record)
	if err != nil {
		return OpenBaoBindingCredential{}, dborderowner.ErrUnavailable
	}
	attestation := ed25519.Sign(i.cfg.SigningKey, proofBody)
	stored, err := i.journal.RecordBindingIssuance(ctx, record, attestation)
	if err != nil || stored != record || ctx.Err() != nil || !time.Now().Before(expiresAt) {
		return OpenBaoBindingCredential{}, bindingPortError(err)
	}
	credential.ExpiresAt = stored.ExpiresAt
	return credential, nil
}

// ReadIssuance returns independently committed evidence for an exact
// attempt. Historical reads remain available after the token expires.
func (i *OpenBaoBindingIssuer) ReadIssuance(ctx context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingIssuance, error) {
	if query.Source != i.cfg.Audit || !i.matchesClaim(query.Claim) {
		return OpenBaoBindingIssuance{}, dborderowner.ErrDenied
	}
	request := query.Claim.Request
	stored, err := i.journal.FindBindingIssuance(ctx, request.Intent.Order, request.RequestID)
	if err != nil || ctx.Err() != nil {
		return OpenBaoBindingIssuance{}, bindingPortError(err)
	}
	if stored.Intent != request.Intent || stored.RequestID != request.RequestID || stored.SourceDigest != i.auditDigest || !i.matchesEnrollment(stored.Enrollment) {
		return OpenBaoBindingIssuance{}, dborderowner.ErrDenied
	}
	return OpenBaoBindingIssuance{Query: query, PermitID: stored.PermitID, PermitProofDigest: stored.PermitProofDigest,
		AccessorHash: stored.AccessorHash, CorrelationHash: stored.CorrelationHash, IssuedAt: stored.IssuedAt, ExpiresAt: stored.ExpiresAt,
		Enrollment: stored.Enrollment}, nil
}

func (i *OpenBaoBindingIssuer) matchesEnrollment(pin databaseidentity.OpenBaoEnrollment) bool {
	return matchesOpenBaoEnrollment(i.cfg.Scope, i.cfg.Audit, i.cfg.EnvironmentScoped, pin) &&
		(!i.cfg.EnvironmentScoped || pin.Generation == i.cfg.Generation)
}

func (i *OpenBaoBindingIssuer) matchesClaim(claim OpenBaoBindingClaim) bool {
	intent := claim.Request.Intent
	target, descriptor, err := i.describer.prepare(intent.Order)
	return err == nil && claim.Target == target && jwsv1.ValidJTI(claim.Request.RequestID) &&
		intent.Operation == descriptor.Operation && intent.TargetDigest == descriptor.TargetDigest && intent.PlanDigest == descriptor.PlanDigest &&
		intent.Principal == descriptor.Principal && intent.PrincipalUID == descriptor.PrincipalUID &&
		workloaddelivery.ValidMaterialDigest(intent.ProviderPlanDigest) && workloaddelivery.ValidMaterialDigest(intent.BindingPayloadDigest)
}

// NewOpenBaoBindingIssuanceVerifier enrolls the issuer's public key for one
// exact audit source. The WAL authority does not hold the signing key.
func NewOpenBaoBindingIssuanceVerifier(audit OpenBaoAuditSource, publicKey ed25519.PublicKey) (
	func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error), error,
) {
	return newOpenBaoBindingIssuanceVerifier(dborderowner.Scope{}, audit, false, "", publicKey)
}

// NewScopedOpenBaoBindingIssuanceVerifier also pins the enrolled incarnation of
// the Environment's native namespace and KV mount.
func NewScopedOpenBaoBindingIssuanceVerifier(scope dborderowner.Scope, audit OpenBaoAuditSource, generation string, publicKey ed25519.PublicKey) (
	func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error), error,
) {
	return newOpenBaoBindingIssuanceVerifier(scope, audit, true, generation, publicKey)
}

func newOpenBaoBindingIssuanceVerifier(scope dborderowner.Scope, audit OpenBaoAuditSource, scoped bool, generation string, publicKey ed25519.PublicKey) (
	func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error), error,
) {
	expected := databaseidentity.OpenBaoEnrollment{}
	if scoped {
		expected = openBaoScopedEnrollment(audit, generation)
	}
	if !validOpenBaoBindingAudit(audit) || len(publicKey) != ed25519.PublicKeySize ||
		!matchesOpenBaoEnrollment(scope, audit, scoped, expected) {
		return nil, dborderowner.ErrInvalid
	}
	verificationKey := bytes.Clone(publicKey)
	source := openBaoAuditSourceDigest(audit)
	return func(ctx context.Context, record dborderowner.BindingIssuance, proof []byte) (bool, error) {
		if ctx.Err() != nil {
			return false, dborderowner.ErrUnavailable
		}
		if record.SourceDigest != source || record.Enrollment != expected || (scoped && record.Intent.Order.Key.Scope != scope) {
			return false, nil
		}
		body, err := bindingIssuanceProofBody(record)
		return err == nil && ed25519.Verify(verificationKey, body, proof), nil
	}, nil
}

func validOpenBaoBindingAudit(source OpenBaoAuditSource) bool {
	vault := source.Vault
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	mountFirst, _, _ := strings.Cut(vault.KVMount, "/")
	return err == nil && origin == vault.Origin && vault.Validate() == nil && vault.AuthMode == vaultkv.AuthProtectedOAuth &&
		mountFirst != "identity" && mountFirst != "cubbyhole" && !strings.Contains(vault.KVMount+"/", "/data/") &&
		jwsv1.ValidID(source.DeviceID) && jwsv1.ValidJTI(source.DeviceEpoch) && jwsv1.ValidID(source.MountAccessor) &&
		jwsv1.ValidID(source.NamespaceID) && (vault.Namespace == "") == (source.NamespaceID == "root")
}

func validIssuanceSigningKey(privateKey ed25519.PrivateKey) bool {
	if len(privateKey) != ed25519.PrivateKeySize {
		return false
	}
	derived := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])
	defer clear(derived)
	return bytes.Equal(privateKey, derived)
}

func openBaoAuditSourceDigest(source OpenBaoAuditSource) string {
	raw, _ := json.Marshal(source)
	return domainDigest("iori/database/openbao/audit-source/v1", raw)
}

func bindingIssuanceProofBody(record dborderowner.BindingIssuance) ([]byte, error) {
	record.IssuedAt, record.ExpiresAt = record.IssuedAt.UTC(), record.ExpiresAt.UTC()
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	return append([]byte("iori/database/openbao/issuance/v1\x00"), raw...), nil
}
