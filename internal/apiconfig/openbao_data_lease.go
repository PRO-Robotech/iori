// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// DatabaseDataEnrollmentPath and DatabaseDataLeasePath are private endpoints
// for the enrolled issuer to read and reserve an active data configuration.
const (
	DatabaseDataEnrollmentPath = "/v1/resolve-openbao-database-data-enrollment"
	DatabaseDataLeasePath      = "/v1/confirm-openbao-database-data-fence"
)

const databaseDataLeaseLimit = 16 << 10

type databaseDataEnrollmentRequest struct {
	Challenge [sha256.Size]byte
	Access    dborderowner.OpenBaoDatabaseDataAccess
}

type databaseDataEnrollmentReply struct {
	Challenge  [sha256.Size]byte
	Enrollment dborderowner.OpenBaoDatabaseDataIssuerEnrollment
}

// DatabaseDataLeaseClientConfig is installed transport and signature trust for
// the lease owner. The caller key is the enrolled data broker identity.
type DatabaseDataLeaseClientConfig struct {
	Origin                 string `json:"origin"`
	PeerURI                string `json:"peerUri"`
	PeerSPKISHA256         string `json:"peerSpkiSha256"`
	ServingCertificateFile string `json:"servingCertificateFile"`
	ClientCertificateFile  string `json:"clientCertificateFile"`
	ClientKeyFile          string `json:"clientKeyFile"`
	LeasePublicKeyFile     string `json:"leasePublicKeyFile"`
}

// DatabaseDataLeaseClient is bound to the Environment independently selected by
// the installed broker. Its two ports each perform a fresh mTLS exchange.
type DatabaseDataLeaseClient struct {
	scope      dborderowner.Scope
	publicKey  ed25519.PublicKey
	enrollment *ownerhttp.Client
	lease      *ownerhttp.Client
}

func OpenDatabaseDataLeaseClient(cfg DatabaseDataLeaseClientConfig, scope dborderowner.Scope, timeout time.Duration) (*DatabaseDataLeaseClient, error) {
	origin, originErr := ioriclient.NormalizeOrigin(cfg.Origin)
	pin, pinErr := ownerFingerprint(cfg.PeerSPKISHA256)
	if originErr != nil || origin != cfg.Origin || pinErr != nil || pin == ([sha256.Size]byte{}) ||
		!ownerhttp.ValidPeerURI(cfg.PeerURI) || databaseDataLeaseNamespace(scope) == "" {
		return nil, errors.New("invalid database data lease transport or scope")
	}
	leaf, err := databaseReferencePinnedLeaf(cfg.ServingCertificateFile, pin)
	if err != nil || !ownerhttp.MatchesPeerURI(leaf, cfg.PeerURI) {
		return nil, errors.New("database data lease requires the pinned owner serving identity")
	}
	pair, err := loadKeyPair(cfg.ClientCertificateFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, errors.New("database data lease requires the installed caller identity")
	}
	public, err := loadD5LeasePublicKey(cfg.LeasePublicKeyFile)
	if err != nil {
		return nil, err
	}
	if err := databaseReferenceSeparateIdentities([]string{cfg.PeerURI}, pin, public,
		[]vaultRouteIdentity{{&pair, x509.ExtKeyUsageClientAuth}}, nil); err != nil {
		return nil, errors.New("database data lease requires separate transport and signing identities")
	}
	roots := x509.NewCertPool()
	// Trust the enrolled non-CA leaf directly and reject any candidate chain
	// rooted in that certificate that presents a different peer key.
	roots.AddCertWithConstraint(leaf, func(chain []*x509.Certificate) error {
		if len(chain) == 0 || sha256.Sum256(chain[0].RawSubjectPublicKeyInfo) != pin {
			return ownerhttp.ErrUnavailable
		}
		return nil
	})
	transport := ownerhttp.Config{
		Origin: origin, Path: DatabaseDataEnrollmentPath, PeerURI: cfg.PeerURI, RootCAs: roots, ClientCertificate: pair,
		Timeout: timeout, MinTLSVersion: tls.VersionTLS13, RequestLimit: databaseDataLeaseLimit, ResponseLimit: databaseDataLeaseLimit,
		CancelDialWithRequest: true,
	}
	enrollment, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	transport.Path = DatabaseDataLeasePath
	lease, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return &DatabaseDataLeaseClient{scope: scope, publicKey: public, enrollment: enrollment, lease: lease}, nil
}

func (c *DatabaseDataLeaseClient) PublicKey() ed25519.PublicKey {
	return slices.Clone(c.publicKey)
}

func (c *DatabaseDataLeaseClient) ResolveEnrollment(ctx context.Context, access dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
	var none dborderowner.OpenBaoDatabaseDataIssuerEnrollment
	if c == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if scope := databaseMetadataWorkloadScope(access.Scope); scope != c.scope || !validDatabaseDataEnrollmentAccess(access) {
		return none, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, access.EvidenceExpiresAt)
	defer cancel()
	request := databaseDataEnrollmentRequest{Access: access}
	if _, err := rand.Read(request.Challenge[:]); err != nil {
		return none, dborderowner.ErrUnavailable
	}
	var reply databaseDataEnrollmentReply
	if err := postDatabaseDataLease(ctx, c.enrollment, request, &reply); err != nil {
		return none, err
	}
	if reply.Challenge != request.Challenge || reply.Enrollment.SourceID != access.Selector.SourceID || reply.Enrollment.Enrollment != access.Enrollment ||
		!currentDatabaseDataEnrollment(reply.Enrollment) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	reply.Enrollment.PolicyExpiresAt = reply.Enrollment.PolicyExpiresAt.UTC()
	return reply.Enrollment, nil
}

func (c *DatabaseDataLeaseClient) ReadLease(ctx context.Context, request dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
	var none dborderowner.OpenBaoDatabaseDataSignedFenceLease
	if c == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if request.Pin.Scope != c.scope || !validDatabaseDataLeaseRequest(request) {
		return none, dborderowner.ErrInvalid
	}
	started := time.Now()
	var signed dborderowner.OpenBaoDatabaseDataSignedFenceLease
	if err := postDatabaseDataLease(ctx, c.lease, request, &signed); err != nil {
		return none, err
	}
	now := time.Now()
	lease := signed.Lease
	expiry := request.Pin.Enrollment.PolicyExpiresAt
	if !sameDatabaseDataLeaseJSON(request, lease.Request) || lease.IssuedAt.Before(started) || lease.IssuedAt.After(now) ||
		!now.Before(lease.ValidUntil) || lease.ValidUntil.After(lease.IssuedAt.Add(dborderowner.OpenBaoBindingRetirementHold)) ||
		(!expiry.IsZero() && lease.ValidUntil.After(expiry)) || len(signed.Signature) != ed25519.SignatureSize {
		return none, dborderowner.ErrUnavailable
	}
	body, err := dborderowner.OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil || !ed25519.Verify(c.publicKey, body, signed.Signature) || ctx.Err() != nil || !time.Now().Before(lease.ValidUntil) {
		return none, dborderowner.ErrUnavailable
	}
	return signed, nil
}

func postDatabaseDataLease(ctx context.Context, client *ownerhttp.Client, request, reply any) error {
	payload, err := json.Marshal(request)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	raw, status, err := client.PostStatus(ctx, payload)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	switch status {
	case http.StatusBadRequest:
		return dborderowner.ErrInvalid
	case http.StatusForbidden:
		return dborderowner.ErrDenied
	case http.StatusNotFound:
		return dborderowner.ErrNotFound
	case http.StatusOK:
		if decodeOpenBaoLeaseJSON(raw, reply) {
			return nil
		}
	}
	return dborderowner.ErrUnavailable
}

func decodeOpenBaoLeaseJSON(raw []byte, value any) bool {
	if json.Unmarshal(raw, value) != nil {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}

func sameDatabaseDataLeaseJSON(a, b any) bool {
	first, err := json.Marshal(a)
	second, otherErr := json.Marshal(b)
	return err == nil && otherErr == nil && bytes.Equal(first, second)
}

func databaseDataLeaseNamespace(s dborderowner.Scope) string {
	a := s.Address
	return databaseidentity.OpenBaoNamespace(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
}

func validDatabaseDataEnrollmentAccess(access dborderowner.OpenBaoDatabaseDataAccess) bool {
	namespace := databaseDataLeaseNamespace(databaseMetadataWorkloadScope(access.Scope))
	return access.Scope.Valid() && namespace != "" && access.Vault.Namespace == namespace && access.Enrollment.Valid() &&
		databaseidentity.ValidSourceID(access.Selector.SourceID) && time.Now().Before(access.EvidenceExpiresAt)
}

func currentDatabaseDataEnrollment(entry dborderowner.OpenBaoDatabaseDataIssuerEnrollment) bool {
	return entry.PolicyExpiresAt.IsZero() || time.Now().Before(entry.PolicyExpiresAt)
}

func validDatabaseDataLeaseRequest(request dborderowner.OpenBaoDatabaseDataFenceRequest) bool {
	pin := request.Pin
	namespace := databaseDataLeaseNamespace(pin.Scope)
	return request.Challenge != ([sha256.Size]byte{}) && namespace != "" && pin.Vault.Namespace == namespace &&
		pin.Enrollment.Enrollment.Valid() && currentDatabaseDataEnrollment(pin.Enrollment)
}
