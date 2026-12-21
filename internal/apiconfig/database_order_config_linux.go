//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// The installation supplies only component identities and trust. An Environment,
// a database order or a user-selected principal cannot be configured here.
type databaseWorkloadConfiguration struct {
	Version                      int                       `json:"version"`
	InstallationID               string                    `json:"installationId"`
	GuardConfigFile              string                    `json:"guardConfigFile"`
	ComponentID                  string                    `json:"componentId"`
	Kaname                       KanameAuthorities         `json:"kaname"`
	IAM                          KanameScopedPeer          `json:"iam"`
	ModelRevision                string                    `json:"modelRevision"`
	ModelDigest                  string                    `json:"modelDigest"`
	MetadataListen               ControllerListener        `json:"metadataListen"`
	MetadataPeers                []databaseWorkloadCaller  `json:"metadataPeers"`
	MetadataVerifier             ReadOwner                 `json:"metadataVerifier"`
	Provider                     ReadOwner                 `json:"provider"`
	ProviderCertificateFile      string                    `json:"providerCertificateFile,omitempty"`
	ServingPinsDirectory         string                    `json:"servingPinsDirectory,omitempty"`
	BindingClientCertificateFile string                    `json:"bindingClientCertificateFile"`
	BindingClientKeyFile         string                    `json:"bindingClientKeyFile"`
	Data                         databaseDataProfileConfig `json:"data"`

	QualificationIssuer *databaseQualificationIssuerEnrollment `json:"qualificationIssuer,omitempty"`
	OrderAdmission      *databaseAdmissionProfile              `json:"orderAdmission,omitempty"`
	NetworkAccess       bool                                   `json:"networkAccess,omitempty"`
}

type databaseWorkloadCaller struct {
	Role            referencemeta.DatabaseOwnerRole `json:"role"`
	URI             string                          `json:"uri"`
	CertificateFile string                          `json:"certificateFile,omitempty"`
	SPKISHA256File  string                          `json:"spkiSha256File,omitempty"`
}

// OpenConfiguredDatabaseWorkload opens both listeners from the same guard
// snapshot. In particular, a configuration rotation between two file reads
// cannot select a different Vault for a previously constructed issuer.
func OpenConfiguredDatabaseWorkload(ctx context.Context, path string) (*http.Server, *http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, nil, dborderowner.ErrUnavailable
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, errors.New("could not read the database workload configuration")
	}
	defer clear(raw)
	var c databaseWorkloadConfiguration
	if err := decodeStrictJSON(raw, &c, "database workload configuration"); err != nil {
		return nil, nil, nil, err
	}
	if c.Version != 1 || !installationIDPattern.MatchString(c.InstallationID) || !spec.ValidComponentID(c.ComponentID) ||
		!validMaterialPath(c.GuardConfigFile) || path == c.GuardConfigFile {
		return nil, nil, nil, errors.New("database workload requires an installation, component and guard profile")
	}
	guard, err := loadVaultWorkloadRouteConfiguration(c.GuardConfigFile)
	if err != nil {
		return nil, nil, nil, err
	}
	runtime, err := c.runtime(ctx, guard)
	if err != nil {
		return nil, nil, nil, err
	}
	return openLoadedDatabaseWorkloadListeners(ctx, guard, runtime)
}

func (c databaseWorkloadConfiguration) runtime(ctx context.Context, guard vaultWorkloadRouteConfiguration) (DatabaseWorkloadRuntime, error) {
	var none DatabaseWorkloadRuntime
	if c.InstallationID == "" || c.InstallationID != guard.InstallationID || guard.NativeObservation == nil ||
		len(guard.NativeObservation.DatabaseMounts) != 1 || guard.Listen.Address == c.MetadataListen.Address ||
		c.NetworkAccess != guard.NativeObservation.Render.DatabaseNetworkAccess ||
		c.Kaname.VaultExchange != (KanameScopedPeer{}) || c.Kaname.VaultIssuerMethod != "" ||
		c.ModelRevision == "" || c.ModelDigest == "" {
		return none, errors.New("database workload requires one native database mount and read-only Kaname registration")
	}
	budget := guard.Timeout.Value()
	peers, err := c.callers(budget)
	if err != nil {
		return none, err
	}
	// Both read channels must resolve to one lease signer. In the unified
	// installation the owner proves possession on each fresh TLS connection.
	var pin [sha256.Size]byte
	if c.ServingPinsDirectory != "" {
		if c.Data.Lease.ServingCertificateFile != "" || c.ProviderCertificateFile != "" {
			return none, dborderowner.ErrInvalid
		}
		c.Data.leaseEnrollment, err = loadDatabaseServerEnrollment(c.ServingPinsDirectory, "d5-lease-server", c.Data.Lease.Origin, c.Data.Lease.PeerURI)
		if err != nil {
			return none, err
		}
		pin = c.Data.leaseEnrollment.pin
	} else {
		_, pin, err = databaseWorkloadLeaf(c.Data.Lease.ServingCertificateFile, c.Data.Lease.PeerURI, x509.ExtKeyUsageServerAuth)
		if err != nil {
			return none, errors.New("database workload requires the public lease owner certificate")
		}
	}
	if err := c.distinctCredentials(); err != nil {
		return none, err
	}
	if configured := c.Data.Lease.PeerSPKISHA256; configured != "" && configured != hex.EncodeToString(pin[:]) {
		return none, dborderowner.ErrInvalid
	}
	c.Data.Lease.PeerSPKISHA256 = hex.EncodeToString(pin[:])
	observations, err := guard.NativeObservation.workloadSource(ctx, guard.InstallationID, guard.Proof.ClusterID)
	if err != nil || observations == nil || observations.exchangeLogin == nil {
		return none, dborderowner.ErrUnavailable
	}
	openData, err := c.Data.profile(guard, observations)
	if err != nil {
		return none, err
	}
	provider, probe, err := c.openProvider(guard, observations)
	if err != nil {
		return none, err
	}
	return DatabaseWorkloadRuntime{
		ComponentID: c.ComponentID, MetadataListen: c.MetadataListen, MetadataPeers: peers, MetadataVerifier: c.MetadataVerifier,
		Registration: DatabaseRegistrationRuntime{Kaname: c.Kaname, IAM: c.IAM, Probe: probe,
			Model: kanameregistry.ModelPin{Revision: c.ModelRevision, Digest: c.ModelDigest}},
		Provider: provider, DataProfile: openData,
		qualificationIssuer: c.QualificationIssuer,
		networkAccess:       c.NetworkAccess,
		orderAdmission:      c.OrderAdmission, leasePublicKeyFile: c.Data.Lease.LeasePublicKeyFile,
	}, nil
}

func (c databaseWorkloadConfiguration) distinctCredentials() error {
	seen := make(map[string]bool)
	provider := c.ProviderCertificateFile
	if c.ServingPinsDirectory != "" {
		provider = filepath.Join(c.ServingPinsDirectory, "iori-controller-database-provider-server.spki.sha256")
	}
	for _, path := range []string{c.BindingClientKeyFile, c.BindingClientCertificateFile,
		c.Data.Lease.ClientKeyFile, c.Data.Lease.ClientCertificateFile,
		c.Data.Lease.LeasePublicKeyFile, c.Data.leaseMaterial(), provider} {
		if !validMaterialPath(path) || seen[path] {
			return errors.New("database workload requires separate lease identities and serving material")
		}
		seen[path] = true
	}
	return nil
}

// Only a dedicated public leaf file is accepted. The inbound mTLS listener
// independently verifies the client's CA. The key and URI select its role.
func databaseWorkloadLeaf(path, uri string, usage x509.ExtKeyUsage) (*x509.Certificate, [sha256.Size]byte, error) {
	var none [sha256.Size]byte
	if !ownerhttp.ValidPeerURI(uri) || !validMaterialPath(path) {
		return nil, none, dborderowner.ErrInvalid
	}
	raw, err := readMaterial(path, maxCertificateSize, false)
	if err != nil {
		return nil, none, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	marker := []byte("-----BEGIN CERTIFICATE-----")
	if !bytes.HasPrefix(raw, marker) || bytes.Count(raw, marker) != 1 || block == nil || block.Type != "CERTIFICATE" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, none, dborderowner.ErrInvalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || cert.IsCA || !ownerhttp.MatchesPeerURI(cert, uri) || len(cert.URIs) != 1 ||
		now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, none, dborderowner.ErrInvalid
	}
	for _, allowed := range cert.ExtKeyUsage {
		if allowed == usage {
			return cert, sha256.Sum256(cert.RawSubjectPublicKeyInfo), nil
		}
	}
	return nil, none, dborderowner.ErrInvalid
}

func (caller databaseWorkloadCaller) pin(directory string) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	if !ownerhttp.ValidPeerURI(caller.URI) || (caller.CertificateFile == "") == (caller.SPKISHA256File == "") {
		return none, dborderowner.ErrInvalid
	}
	if directory == "" {
		_, pin, err := databaseWorkloadLeaf(caller.CertificateFile, caller.URI, x509.ExtKeyUsageClientAuth)
		return pin, err
	}
	var name, uri string
	switch caller.Role {
	case referencemeta.DatabaseDeclarationRole:
		name, uri = "iori-api-to-proxy-client", "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
	case referencemeta.DatabaseProvisionerRole:
		name, uri = "iori-controller-to-proxy-client", "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"
	case referencemeta.DatabaseVerifierRole:
		name, uri = "iori-proxy-to-database-metadata-client", "spiffe://iori-kind.local/database-workload/verifier"
	default:
		return none, dborderowner.ErrInvalid
	}
	if !validMaterialPath(directory) || caller.URI != uri || caller.SPKISHA256File != filepath.Join(directory, name+".spki.sha256") {
		return none, dborderowner.ErrInvalid
	}
	return databaseProjectedPin(caller.SPKISHA256File)
}

func (c databaseWorkloadConfiguration) callers(budget time.Duration) ([]referencemeta.DatabaseOwnerPeer, error) {
	verifier, err := loadWorkloadOwnerTransport(c.MetadataVerifier, budget)
	if err != nil {
		return nil, err
	}
	leaf := verifier.ClientCertificate.Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return nil, dborderowner.ErrInvalid
	}
	verifierPin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	peers := make([]referencemeta.DatabaseOwnerPeer, 0, len(c.MetadataPeers))
	seen := make(map[string]bool)
	keys := make(map[[sha256.Size]byte]bool)
	var declaration, provisioner, confirmed bool
	for _, caller := range c.MetadataPeers {
		pin, err := caller.pin(c.ServingPinsDirectory)
		if err != nil || seen[caller.URI] || keys[pin] {
			return nil, errors.New("database metadata requires distinct public client identities")
		}
		seen[caller.URI], keys[pin] = true, true
		switch caller.Role {
		case referencemeta.DatabaseDeclarationRole:
			declaration = true
		case referencemeta.DatabaseProvisionerRole:
			provisioner = true
		case referencemeta.DatabaseVerifierRole:
			if caller.URI == leaf.URIs[0].String() && pin == verifierPin {
				confirmed = true
			}
		default:
			return nil, dborderowner.ErrInvalid
		}
		peers = append(peers, referencemeta.DatabaseOwnerPeer{Role: caller.Role, URI: caller.URI, SPKISHA256: pin})
	}
	if !declaration || !provisioner || !confirmed {
		return nil, errors.New("database metadata requires declaration and provisioning callers and the installed verifier")
	}
	return peers, nil
}
