// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadgrant proves one approved workload read to the Vault guard.
package workloadgrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/edwards25519"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	proofType = "iori-vault-workload-operation+jwt"
	// MaxProofBytes accommodates one 2 KiB Vault path and the selected keys
	// of all 32 bindings that can refer to one document in a launch plan.
	MaxProofBytes = 24 << 10
	maxKeys       = 32
)

var (
	ErrProof  = errors.New("invalid workload Vault operation proof")
	ErrConfig = errors.New("invalid workload Vault operation proof configuration")

	dnsLabel   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	issuerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~:/-]{0,255}$`)
)

// Config pins one installed workload profile and its authoritative Vault mount.
// Audience identifies the proof verifier. VaultAudience identifies the native
// OAuth resource server and is distinct from the proof audience.
type Config struct {
	InstallationID string
	ClusterID      string
	ProfileID      string
	ProfileDigest  string
	Audience       string
	OAuthIssuer    string
	VaultAudience  string
	Endpoint       vaultkv.Endpoint
	JobTargetID    string // Empty selects Deployment proofs. A Job profile pins its exact jobs target.
}

// ApprovalQuery identifies a Pod and its private delivery plan.
type ApprovalQuery = workloaddelivery.PrepareQuery

// Approval binds the authenticated Pod birth, owner chain, active target and
// applied ACL. Scope.AccountID is the Pod's namespace and Scope.ApplicationID
// is its Kubernetes ServiceAccount name.
type Approval struct {
	Query                      ApprovalQuery
	Scope                      workloaddelivery.Scope
	AuditID, PodOwnerUID       string
	RootControllerUID          string
	FenceTargetID              string
	ProtectedTargetsDigest     string
	FenceInventoryDigest       string
	ACLDigest                  string
	Projection                 vaultgrant.AppliedProjection
	ProfileTokenAudience       string
	VaultAudience              string
	ServiceAccountID, ClientID string
	Job                        JobProvenance
}

// JobProvenance binds the native Job and approved run observed by the delivery
// owner. The Vault guard must independently observe the same provenance.
type JobProvenance struct {
	OwnerID          string `json:"owner_id"`
	TargetID         string `json:"target_id"`
	ControllerID     string `json:"controller_id"`
	RunKey           string `json:"run_key"`
	DefinitionDigest string `json:"definition_digest"`
	ChangeDigest     string `json:"change_digest"`
	Name             string `json:"name"`
	UID              string `json:"uid"`
}

// Request is one exact, time-limited read at the pinned KV v2 endpoint.
// Keys must be sorted and unique. The caller must obtain Approval and the selected keys from trusted
// readers before signing. The verifier authenticates the proof and binds the
// token. The Vault guard still has to check current approval and keys, compare
// the observed HTTP request and durably consume AttemptID before using it.
type Request struct {
	AttemptID           string
	StartedAt, Deadline time.Time
	Approval            Approval
	Endpoint            vaultkv.Endpoint
	Reference           workloaddelivery.Reference
	Keys                []string
	Token               vaultgrant.ProtectedToken
}

type Signer struct {
	config Config
	key    vaultgrant.SigningKey
}

type Verifier struct {
	config Config
	key    vaultgrant.RoleKey
}

func NewSigner(config Config, key vaultgrant.SigningKey) (*Signer, error) {
	if !config.valid(key.Issuer, key.KeyID) || len(key.Key) != ed25519.PrivateKeySize ||
		!slices.Equal(key.Key, ed25519.NewKeyFromSeed(key.Key.Seed())) {
		return nil, ErrConfig
	}
	key.Key = slices.Clone(key.Key)
	return &Signer{config: config, key: key}, nil
}

func NewVerifier(config Config, key vaultgrant.RoleKey) (*Verifier, error) {
	if !config.valid(key.Issuer, key.KeyID) || len(key.Key) != ed25519.PublicKeySize {
		return nil, ErrConfig
	}
	point, err := new(edwards25519.Point).SetBytes(key.Key)
	if err != nil || !slices.Equal(point.Bytes(), key.Key) ||
		new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, ErrConfig
	}
	key.Key = slices.Clone(key.Key)
	return &Verifier{config: config, key: key}, nil
}

func (c Config) valid(issuer, keyID string) bool {
	return jwsv1.ValidID(c.InstallationID) && jwsv1.ValidID(c.ClusterID) &&
		jwsv1.ValidID(c.ProfileID) && workloaddelivery.ValidMaterialDigest(c.ProfileDigest) &&
		(c.JobTargetID == "" || jwsv1.ValidID(c.JobTargetID)) &&
		issuerName.MatchString(issuer) && jwsv1.ValidID(keyID) && issuerName.MatchString(c.Audience) &&
		validOAuthIdentifier(c.OAuthIssuer) && validOAuthIdentifier(c.VaultAudience) &&
		c.Audience != c.VaultAudience && c.Audience != c.OAuthIssuer && c.VaultAudience != c.OAuthIssuer &&
		issuer != c.OAuthIssuer && c.Endpoint.AuthMode == vaultkv.AuthProtectedOAuth && c.Endpoint.Validate() == nil
}

// Endpoint returns the authoritative Vault endpoint pinned by the signer.
func (s *Signer) Endpoint() vaultkv.Endpoint {
	if s == nil {
		return vaultkv.Endpoint{}
	}
	return s.config.Endpoint
}

// Endpoint returns the authoritative Vault endpoint pinned by the verifier.
func (v *Verifier) Endpoint() vaultkv.Endpoint {
	if v == nil {
		return vaultkv.Endpoint{}
	}
	return v.config.Endpoint
}

// Sign issues a separate operation proof for an authenticated native OAuth
// credential. It signs the digest and identity, never the bearer itself.
func (s *Signer) Sign(now time.Time, request Request) (string, error) {
	issued := now.Truncate(time.Millisecond)
	if s == nil || !request.valid(s.config, issued, now) {
		return "", ErrProof
	}
	return signProof(s.key, makeClaims(s.config, s.key.Issuer, request, issued))
}

// Verify checks the exact proof and the identity and digest of the OAuth
// credential independently authenticated by the calling guard.
func (v *Verifier) Verify(now time.Time, compact string, token vaultgrant.ProtectedToken) (Request, error) {
	if v == nil {
		return Request{}, ErrProof
	}
	var claims proofClaims
	decoded, ok := jwsv1.DecodeBounded(compact, proofType, MaxProofBytes, &claims)
	if !ok || decoded.KeyID != v.key.KeyID || !claims.matches(v.config, v.key.Issuer, token) ||
		!ed25519.Verify(v.key.Key, decoded.SigningInput, decoded.Signature) {
		return Request{}, ErrProof
	}
	request := claims.request(v.config.Endpoint, token)
	if !request.valid(v.config, time.UnixMilli(claims.IssuedAtMS), now) {
		return Request{}, ErrProof
	}
	return request, nil
}

func (r Request) valid(config Config, issued, now time.Time) bool {
	return jwsv1.ValidJTI(r.AttemptID) && validWindow(r.StartedAt, issued, r.Deadline, now) &&
		r.Endpoint == config.Endpoint && r.Approval.valid(config) && r.validToken(config) &&
		r.Reference.Valid() && strings.HasPrefix(r.Reference.Path, config.Endpoint.KVMount+"/data/") && validKeys(r.Keys)
}

func (r Request) validToken(config Config) bool {
	token := r.Token
	actor := token.Actor
	return token.Issuer == config.OAuthIssuer && token.Audience == config.VaultAudience &&
		token.Digest != ([sha256.Size]byte{}) && actor.SubjectID == "service_account:"+r.Approval.ServiceAccountID &&
		actor.ClientID == r.Approval.ClientID && actor.AccountID == r.Approval.Scope.AccountID &&
		actor.Level == 0 && !r.Deadline.After(actor.ExpiresAt)
}

func (a Approval) valid(config Config) bool {
	query, scope := a.Query, a.Scope
	return scope.Valid() && scope.InstallationID == config.InstallationID && scope.ClusterID == config.ClusterID &&
		scope.ProfileID == config.ProfileID && scope.ProfileDigest == config.ProfileDigest &&
		scope.VaultNamespace == config.Endpoint.Namespace && dnsLabel.MatchString(scope.AccountID) &&
		query.ProfileID == scope.ProfileID && query.LaunchPlanDigest == scope.LaunchPlanDigest &&
		validPodName(query.PodName) && jwsv1.ValidJTI(query.PodUID) &&
		workloaddelivery.ValidMaterialDigest(query.MaterialDigest) &&
		jwsv1.ValidJTI(a.AuditID) && jwsv1.ValidJTI(a.PodOwnerUID) && jwsv1.ValidJTI(a.RootControllerUID) &&
		jwsv1.ValidID(a.FenceTargetID) && workloaddelivery.ValidMaterialDigest(a.ProtectedTargetsDigest) &&
		workloaddelivery.ValidMaterialDigest(a.FenceInventoryDigest) && workloaddelivery.ValidMaterialDigest(a.ACLDigest) &&
		a.Projection.Valid() &&
		validOAuthIdentifier(a.ProfileTokenAudience) && a.VaultAudience == config.VaultAudience &&
		a.ProfileTokenAudience != a.VaultAudience && a.ProfileTokenAudience != config.OAuthIssuer &&
		a.ProfileTokenAudience != config.Audience && jwsv1.ValidID(a.ServiceAccountID) && jwsv1.ValidID(a.ClientID) &&
		a.validJob(config.JobTargetID)
}

func (a Approval) validJob(targetID string) bool {
	job := a.Job
	if targetID == "" {
		return job == (JobProvenance{})
	}
	scope := a.Scope
	if job.TargetID != targetID || !jwsv1.ValidID(job.OwnerID) || !jwsv1.ValidID(job.ControllerID) ||
		!jwsv1.ValidID(job.RunKey) || !dnsLabel.MatchString(scope.ComponentID) ||
		!workloaddelivery.ValidMaterialDigest(job.DefinitionDigest) || !workloaddelivery.ValidMaterialDigest(job.ChangeDigest) ||
		job.UID != a.PodOwnerUID || job.UID != a.RootControllerUID || job.UID == a.Query.PodUID {
		return false
	}
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: job.RunKey,
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	return job.Name == jobledger.JobName(key)
}

func validPodName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validOAuthIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 1024 {
		return false
	}
	for i := range len(value) {
		if value[i] <= ' ' || value[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validKeys(keys []string) bool {
	if len(keys) == 0 || len(keys) > maxKeys {
		return false
	}
	for i, key := range keys {
		if !vaultinput.ValidKey(key) || (i > 0 && keys[i-1] >= key) {
			return false
		}
	}
	return true
}

func validWindow(started, issued, deadline, now time.Time) bool {
	return validTime(started) && validTime(issued) && validTime(deadline) &&
		!issued.Before(started) && !issued.After(now) && now.Before(deadline) &&
		deadline.Sub(started) <= vaultkv.MaxOperationTime
}

func validTime(value time.Time) bool {
	epoch := value.UnixMilli()
	return epoch > 0 && epoch <= jwsv1.MaxSafeEpoch && value.Equal(value.Truncate(time.Millisecond))
}
