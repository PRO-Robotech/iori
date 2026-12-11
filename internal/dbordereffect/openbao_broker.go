// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	maxOpenBaoBindingRequest = 128 << 10
	maxOpenBaoBindingToken   = 16 << 10
	maxOpenBaoBindingTTL     = 30 * time.Second
	bindingTemplate          = `{"options":{"cas":0},"data":{"ca":"string","dsn":"string"}}`
	// OpenBaoEffectRequestHeader carries the broker-generated WAL request UID.
	// Configure the native audit device to record this header for independent
	// outcome correlation. This header conveys no authorization.
	OpenBaoEffectRequestHeader = "X-Iori-Database-Effect-Request"
)

var (
	ErrOpenBaoBindingUnconfirmed = errors.New("OpenBao database binding write unconfirmed")
	bindingSourceID              = regexp.MustCompile(`^db-[0-9a-f]{64}$`)
	openBaoBrokerPrincipal       = regexp.MustCompile(`^[!-~]{1,256}$`)
	openBaoBindingToken          = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// OpenBaoBrokerIdentity is the installed publisher principal and its stable UID.
type OpenBaoBrokerIdentity struct {
	Principal string
	UID       string
}

// OpenBaoBindingTarget is an approved literal KV v2 route. Binding.Reference
// contains the ACL data path (without /v1/) and initial physical version.
type OpenBaoBindingTarget struct {
	Vault   vaultkv.Endpoint
	Binding dborderowner.Binding
}

// OpenBaoBindingValues is the complete payload of the initial database binding.
type OpenBaoBindingValues struct {
	CA  string `json:"ca"`
	DSN string `json:"dsn"`
}

type OpenBaoBindingClaim struct {
	Target  OpenBaoBindingTarget
	Request dborderowner.EffectRequest
}

type SignedOpenBaoBindingPermit struct {
	Permit dborderowner.EffectPermit
	Proof  []byte
}

// OpenBaoBindingCredential belongs exclusively to one short-lived claim. The
// enrolled issuer must mint a one-use service token with create-only rights
// on this exact data path and with no default or inherited privileges.
type OpenBaoBindingCredential struct {
	Claim     OpenBaoBindingClaim
	Token     string
	ExpiresAt time.Time
}

// OpenBaoBindingReceipt is a write acknowledgement only. The owner still
// requires independent native audit and exact version-1 readback evidence.
type OpenBaoBindingReceipt struct {
	BrokerRequestID string
	VaultRequestID  string
	Version         string
}

// OpenBaoBrokerConfig enrolls one environment and one active OpenBao origin.
// ServerSPKISHA256 comes from the same active enrollment as the issuer and
// current observer. Each binding POST also requires CA and hostname validation.
// ExpectedBinding is the enrolled registry's path resolver. CurrentPlan comes
// from independently approved inputs. SignPermit authorizes the late payload
// fingerprint against independently proven CNPG credential material. The
// fingerprint key belongs to the owner and its exact credential authority.
// AttestAuditClock checks that the complete installed clock contract is
// currently valid for this scope and native audit source.
type OpenBaoBrokerConfig struct {
	Scope            dborderowner.Scope
	Vault            vaultkv.Endpoint
	VaultPathPrefix  string
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	AuditClock       OpenBaoAuditClockPolicy
	AttestAuditClock func(context.Context, OpenBaoAuditClockQuery) (OpenBaoAuditClockProof, error)
	Identity         OpenBaoBrokerIdentity
	FingerprintKeyID string
	FingerprintKey   [sha256.Size]byte
	ExpectedBinding  func(dborderowner.Key) (dborderowner.Binding, error)
	CurrentPlan      func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error)
	SignPermit       func(context.Context, OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error)
	IssueCredential  func(context.Context, OpenBaoBindingClaim, SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error)
	Fence            *dborderowner.EffectFence
}

type consumeOpenBaoBindingPermit func(context.Context, dborderowner.EffectPermit, dborderowner.EffectRequest, []byte) (dborderowner.EffectDispatch, error)

type OpenBaoBroker struct {
	config  OpenBaoBrokerConfig
	origin  url.URL
	client  *http.Client
	consume consumeOpenBaoBindingPermit
}

func NewOpenBaoBroker(cfg OpenBaoBrokerConfig) (*OpenBaoBroker, error) {
	if cfg.Fence == nil {
		return nil, dborderowner.ErrInvalid
	}
	return newOpenBaoBroker(cfg, cfg.Fence.Consume)
}

func newOpenBaoBroker(cfg OpenBaoBrokerConfig, consume consumeOpenBaoBindingPermit) (*OpenBaoBroker, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Vault.Origin)
	mount, _, _ := strings.Cut(cfg.Vault.KVMount+"/data/", "/data/")
	mountFirst, _, _ := strings.Cut(mount, "/")
	dataPrefix := mount + "/data/"
	probe := workloaddelivery.Reference{Path: cfg.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	if err != nil || origin != cfg.Vault.Origin || cfg.Vault.Validate() != nil || cfg.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		mount != cfg.Vault.KVMount || mountFirst == "identity" || mountFirst == "cubbyhole" ||
		!strings.HasPrefix(cfg.VaultPathPrefix, dataPrefix) || len(cfg.VaultPathPrefix) <= len(dataPrefix) || !validBindingCoordinate(cfg.Vault, probe) ||
		!validBindingScope(cfg.Scope) || !openBaoBrokerPrincipal.MatchString(cfg.Identity.Principal) || !jwsv1.ValidJTI(cfg.Identity.UID) ||
		!jwsv1.ValidID(cfg.FingerprintKeyID) ||
		cfg.FingerprintKey == ([sha256.Size]byte{}) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) ||
		cfg.Timeout <= 0 || !cfg.AuditClock.valid(cfg.Vault) || cfg.AttestAuditClock == nil ||
		cfg.ExpectedBinding == nil || cfg.CurrentPlan == nil || cfg.SignPermit == nil || cfg.IssueCredential == nil || consume == nil {
		return nil, dborderowner.ErrInvalid
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.Timeout = min(cfg.Timeout, vaultkv.MaxOperationTime)
	cfg.RootCAs = cfg.RootCAs.Clone()
	client := openBaoBindingClient(cfg)
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &OpenBaoBroker{config: cfg, origin: *parsed, client: client, consume: consume}, nil
}

// Describe gives the plan builder the binding template and exact registry
// route. Both are available before CNPG generates credentials.
func (b *OpenBaoBroker) Describe(order dborderowner.EffectOrder) (dborderowner.EffectDescriptor, error) {
	_, descriptor, err := b.prepare(order)
	return descriptor, err
}

// BindingPayloadDigest is used by the signing authority with independently
// obtained credential material for the approved native database and CA.
func (b *OpenBaoBroker) BindingPayloadDigest(order dborderowner.EffectOrder, values OpenBaoBindingValues) (string, error) {
	_, descriptor, err := b.prepare(order)
	if err != nil {
		return "", err
	}
	body, err := bindingBody(values)
	if err != nil {
		return "", err
	}
	defer clear(body)
	return b.payloadDigest(descriptor.TargetDigest, body), nil
}

// Write sends one CAS=0 POST only after a fresh, exact WAL-confirmed dispatch.
// A spent or unresolved permit is handled by external recovery.
func (b *OpenBaoBroker) Write(ctx context.Context, order dborderowner.EffectOrder, values OpenBaoBindingValues) (OpenBaoBindingReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, b.config.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return OpenBaoBindingReceipt{}, dborderowner.ErrUnavailable
	}
	target, descriptor, err := b.prepare(order)
	if err != nil {
		return OpenBaoBindingReceipt{}, err
	}
	body, err := bindingBody(values)
	if err != nil {
		return OpenBaoBindingReceipt{}, err
	}
	defer clear(body)
	plan, err := b.config.CurrentPlan(ctx, order)
	if err != nil || ctx.Err() != nil {
		return OpenBaoBindingReceipt{}, bindingPortError(err)
	}
	planDigest, err := dborderowner.CanonicalEffectPlanDigest(plan)
	if err != nil || plan.Order != order || !slices.Contains(plan.Operations, descriptor) {
		return OpenBaoBindingReceipt{}, dborderowner.ErrDenied
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return OpenBaoBindingReceipt{}, dborderowner.ErrUnavailable
	}
	claim := OpenBaoBindingClaim{Target: target, Request: dborderowner.EffectRequest{RequestID: id.String(),
		Intent: dborderowner.EffectIntent{Order: order, Operation: descriptor.Operation, ProviderPlanDigest: planDigest,
			TargetDigest: descriptor.TargetDigest, PlanDigest: descriptor.PlanDigest, Principal: descriptor.Principal,
			PrincipalUID: descriptor.PrincipalUID, BindingPayloadDigest: b.payloadDigest(descriptor.TargetDigest, body)}}}
	signed, err := b.config.SignPermit(ctx, claim)
	permit := signed.Permit
	if err != nil || ctx.Err() != nil || permit.RequestID != claim.Request.RequestID || permit.Intent != claim.Request.Intent || !jwsv1.ValidJTI(permit.ID) ||
		!time.Now().Before(permit.ExpiresAt) || !permit.ExpiresAt.Equal(permit.ExpiresAt.Truncate(time.Microsecond)) ||
		len(signed.Proof) == 0 || len(signed.Proof) > maxProofSize {
		return OpenBaoBindingReceipt{}, bindingPortError(err)
	}
	proof := bytes.Clone(signed.Proof)
	defer clear(proof)
	proofDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(proof))

	ctx, cancelPermit := context.WithDeadline(ctx, permit.ExpiresAt)
	defer cancelPermit()
	clockDeadline, err := b.auditClockDeadline(ctx)
	if err != nil {
		return OpenBaoBindingReceipt{}, err
	}
	deadline, _ := ctx.Deadline()
	if clockDeadline.Before(deadline) {
		deadline = clockDeadline
	}
	if !time.Now().Before(b.config.AuditClock.latestSend(deadline)) {
		return OpenBaoBindingReceipt{}, dborderowner.ErrUnavailable
	}
	started := time.Now()
	credential, err := b.config.IssueCredential(ctx, claim, SignedOpenBaoBindingPermit{Permit: permit, Proof: proof})
	if err != nil || ctx.Err() != nil || credential.Claim != claim || !time.Now().Before(credential.ExpiresAt) ||
		credential.ExpiresAt.After(started.Add(maxOpenBaoBindingTTL)) ||
		len(credential.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(credential.Token) {
		return OpenBaoBindingReceipt{}, bindingPortError(err)
	}
	ctx, cancelCredential := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancelCredential()
	if credential.ExpiresAt.Before(deadline) {
		deadline = credential.ExpiresAt
	}
	request, err := b.bindingRequest(ctx, claim, credential.Token, body)
	if err != nil || ctx.Err() != nil || !time.Now().Before(b.config.AuditClock.latestSend(deadline)) {
		return OpenBaoBindingReceipt{}, dborderowner.ErrUnavailable
	}
	dispatch, err := b.consume(ctx, permit, claim.Request, proof)
	sample := time.Now()
	if err != nil {
		return OpenBaoBindingReceipt{}, bindingPortError(err)
	}
	if ctx.Err() != nil || !sameDispatch(dispatch, permit, claim.Request.RequestID, proofDigest) {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	if !b.config.AuditClock.sendWindow(sample, dispatch.ConsumedAt, deadline).wait(ctx) {
		return OpenBaoBindingReceipt{}, ErrOpenBaoBindingUnconfirmed
	}
	return b.postBinding(request, claim.Request.RequestID)
}

func (b *OpenBaoBroker) prepare(order dborderowner.EffectOrder) (OpenBaoBindingTarget, dborderowner.EffectDescriptor, error) {
	if order.Key.Scope != b.config.Scope || !dnsLabel.MatchString(order.Key.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, dborderowner.ErrDenied
	}
	binding, err := b.config.ExpectedBinding(order.Key)
	if err != nil {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, bindingPortError(err)
	}
	if !bindingSourceID.MatchString(binding.SourceID) || binding.LogicalVersion != "initial" ||
		binding.Reference.Path != b.config.VaultPathPrefix+"/"+binding.SourceID || !validBindingCoordinate(b.config.Vault, binding.Reference) {
		return OpenBaoBindingTarget{}, dborderowner.EffectDescriptor{}, dborderowner.ErrDenied
	}
	target := OpenBaoBindingTarget{Vault: b.config.Vault, Binding: binding}
	a := order.Key.Scope.Address
	coordinates := []string{order.Key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID,
		order.Key.RequestID, order.AttemptID, order.DecisionID, target.Vault.Origin, target.Vault.Namespace, target.Vault.KVMount,
		binding.SourceID, binding.LogicalVersion, binding.Reference.Path, binding.Reference.Version, http.MethodPost}
	raw, _ := json.Marshal(coordinates)
	targetDigest := domainDigest("iori/database/openbao/initial-target/v1", raw)
	descriptor := dborderowner.EffectDescriptor{Operation: dborderowner.CreateBinding, TargetDigest: targetDigest,
		PlanDigest: domainDigest("iori/database/openbao/initial-template/v1", []byte(b.config.FingerprintKeyID+"\x00"+bindingTemplate)),
		Principal:  b.config.Identity.Principal, PrincipalUID: b.config.Identity.UID}
	return target, descriptor, nil
}

func (b *OpenBaoBroker) payloadDigest(targetDigest string, body []byte) string {
	mac := hmac.New(sha256.New, b.config.FingerprintKey[:])
	_, _ = mac.Write([]byte("iori/database/openbao/initial-body/v1\x00" + targetDigest + "\x00"))
	_, _ = mac.Write(body)
	return fmt.Sprintf("sha256:%x", mac.Sum(nil))
}

func bindingBody(values OpenBaoBindingValues) ([]byte, error) {
	if values.CA == "" || values.DSN == "" || len(values.CA) > maxOpenBaoBindingRequest || len(values.DSN) > maxOpenBaoBindingRequest ||
		!utf8.ValidString(values.CA) || !utf8.ValidString(values.DSN) {
		return nil, dborderowner.ErrInvalid
	}
	type cas struct {
		CAS int `json:"cas"`
	}
	body, err := json.Marshal(struct {
		Options cas                  `json:"options"`
		Data    OpenBaoBindingValues `json:"data"`
	}{Options: cas{CAS: 0}, Data: values})
	if err != nil || len(body) > maxOpenBaoBindingRequest {
		clear(body)
		return nil, dborderowner.ErrInvalid
	}
	return body, nil
}

func validBindingScope(scope dborderowner.Scope) bool {
	a := scope.Address
	return jwsv1.ValidID(scope.InstallationID) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID)
}

func validBindingCoordinate(vault vaultkv.Endpoint, reference workloaddelivery.Reference) bool {
	return reference.Version == "1" && reference.Valid() && len(vault.Origin)+len(vault.Namespace)+len(reference.Path) <= 1024
}

func bindingPortError(err error) error {
	switch {
	case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrNotFound):
		return dborderowner.ErrDenied
	case errors.Is(err, dborderowner.ErrConflict):
		return dborderowner.ErrConflict
	default:
		return dborderowner.ErrUnavailable
	}
}
