// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type databaseReferenceLeaseSigner struct {
	Origin                 string
	PeerURI                string
	PeerSPKISHA256         string `json:"peerSpkiSha256"`
	ServingCertificateFile string
	ClientCertificateFile  string
	ClientKeyFile          string
}

// DatabaseReferenceLeasePath is the listener path of the independent
// installation authority that can sign a challenged OpenBao fence lease.
const DatabaseReferenceLeasePath = "/v1/confirm-openbao-binding-fence"

const databaseReferenceLeaseLimit = 16 << 10

type databaseReferenceLeaseClient struct {
	http *ownerhttp.Client
}

func (s databaseReferenceLeaseSigner) openWithTrust(timeout time.Duration, enrollmentTrust *databaseServerEnrollment) (databaseReferenceLeaseClient, *tls.Certificate, [sha256.Size]byte, error) {
	var none databaseReferenceLeaseClient
	var noPin [sha256.Size]byte
	origin, originErr := ioriclient.NormalizeOrigin(s.Origin)
	pin, pinErr := ownerFingerprint(s.PeerSPKISHA256)
	if originErr != nil || origin != s.Origin || pinErr != nil || pin == noPin || !ownerhttp.ValidPeerURI(s.PeerURI) {
		return none, nil, noPin, errors.New("database reference requires the exact HTTPS lease signer origin and peer")
	}
	roots, err := enrollmentTrust.leaseRoots(s.ServingCertificateFile, origin, s.PeerURI, pin)
	if err != nil {
		return none, nil, noPin, errors.New("database reference requires the pinned lease signer serving identity")
	}
	pair, err := loadKeyPair(s.ClientCertificateFile, s.ClientKeyFile)
	if err != nil {
		return none, nil, noPin, errors.New("database reference requires a distinct lease signer client identity")
	}
	client, err := ownerhttp.New(ownerhttp.Config{
		Origin: origin, Path: DatabaseReferenceLeasePath, PeerURI: s.PeerURI, RootCAs: roots, ClientCertificate: pair,
		Timeout: timeout, MinTLSVersion: tls.VersionTLS13, RequestLimit: databaseReferenceLeaseLimit, ResponseLimit: databaseReferenceLeaseLimit,
	})
	if err != nil {
		return none, nil, noPin, err
	}
	return databaseReferenceLeaseClient{http: client}, &pair, pin, nil
}

// The fence checks signature, freshness and bounds after the authenticated
// exchange. The transport also requires an unambiguous envelope echoing the
// precise request before giving the signed value to the fence.
func (c databaseReferenceLeaseClient) read(ctx context.Context, request dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
	var none dborderowner.OpenBaoBindingSignedFenceLease
	if ctx == nil || ctx.Err() != nil || c.http == nil {
		return none, dborderowner.ErrUnavailable
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	raw, err := c.http.Post(ctx, payload)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var signed dborderowner.OpenBaoBindingSignedFenceLease
	if err := json.Unmarshal(raw, &signed); err != nil || len(signed.Signature) != ed25519.SignatureSize {
		return none, dborderowner.ErrUnavailable
	}
	response, err := json.Marshal(signed)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), response) {
		return none, dborderowner.ErrUnavailable
	}
	echo, err := json.Marshal(signed.Lease.Request)
	if err != nil || !bytes.Equal(payload, echo) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	return signed, nil
}

func databaseReferencePinnedLeaf(path string, serverPin [sha256.Size]byte) (*x509.Certificate, error) {
	invalid := errors.New("database reference owner requires the exact serving leaf")
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return nil, invalid
	}
	raw = bytes.TrimSpace(raw)
	block, extra := pem.Decode(raw)
	marker := []byte("-----BEGIN CERTIFICATE-----")
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
		!bytes.HasPrefix(raw, marker) || bytes.Count(raw, marker) != 1 || len(bytes.TrimSpace(extra)) != 0 {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != serverPin {
		return nil, invalid
	}
	return leaf, nil
}

func databaseReferenceSeparateIdentities(reserved []string, callerPin [sha256.Size]byte, leaseKey ed25519.PublicKey,
	identities []vaultRouteIdentity, additionalPins [][sha256.Size]byte,
) error {
	leaseSPKI, err := x509.MarshalPKIXPublicKey(leaseKey)
	if err != nil || separateVaultRouteIdentities(reserved, identities) != nil {
		return errors.New("database reference owner requires separate enrolled API, WAL, and IAM identities")
	}
	leasePin := sha256.Sum256(leaseSPKI)
	if leasePin == callerPin {
		return errors.New("database reference owner requires an independent lease signer")
	}
	seen := map[[sha256.Size]byte]bool{leasePin: true, callerPin: true}
	for _, identity := range identities {
		additionalPins = append(additionalPins, sha256.Sum256(identity.certificate.Leaf.RawSubjectPublicKeyInfo))
	}
	for _, pin := range additionalPins {
		if seen[pin] {
			return errors.New("database reference owner requires separate signing and transport keys")
		}
		seen[pin] = true
	}
	return nil
}
