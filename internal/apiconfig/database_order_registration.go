// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DatabaseRegistrationRuntime derives environment offers, binding
// declarations and workload access from the same live, read-only Kaname
// authorities. The provider probe belongs to the writer. The metadata
// process never receives a database provisioning credential.
type DatabaseRegistrationRuntime struct {
	Kaname KanameAuthorities
	IAM    KanameScopedPeer
	Model  kanameregistry.ModelPin
	// On a shared installation this checks provisioning capacity before
	// the first spec. Binding reads still use the exact scoped provider.
	Probe dborderowner.DatabaseProviderProbe
	// Shared installations read the last local SQL-directory observation.
	offerReady      func(context.Context) error
	Workloads       []dbordereffect.DatabaseComponentProfile
	ResolveWorkload DatabaseMetadataWorkloadResolver
}

// DatabaseMetadataWorkloadResolver selects a component profile from the
// current trusted target enrollment. The workloaddelivery.Scope is a selector.
// The installed approver independently verifies the active target and identity.
type DatabaseMetadataWorkloadResolver func(context.Context, workloaddelivery.Scope) (dbordereffect.DatabaseComponentProfile, error)

func (cfg DatabaseOrderMetadataRuntime) validGrantProfile() bool {
	r := cfg.Registered
	if cfg.Registry.EnvironmentScoped && (r == nil || cfg.ResolveScope == nil || cfg.Registry.Vault.Namespace != "" || r.offerReady == nil || r.Probe == nil) {
		return false
	}
	if r == nil {
		return cfg.ResolveScope == nil && (cfg.Declaration != nil || cfg.Workload != nil) &&
			(cfg.Workload != nil) == (cfg.PrimaryKVMount != "")
	}
	if cfg.Declaration != nil || cfg.Workload != nil || cfg.PrimaryKVMount == "" || cfg.PrimaryKVMount == cfg.Registry.Vault.KVMount {
		return false
	}
	if cfg.ResolveScope == nil {
		return r.ResolveWorkload == nil && r.Probe != nil && len(r.Workloads) > 0
	}
	registry := cfg.Registry
	return r.ResolveWorkload != nil && (r.Probe != nil) == cfg.Registry.EnvironmentScoped && (r.offerReady != nil) == cfg.Registry.EnvironmentScoped && len(r.Workloads) == 0 &&
		cfg.Database == (Database{}) && cfg.Issue == nil && registry.Scope.Address == (store.Address{}) &&
		registry.ClusterID == "" && registry.NamespaceUID == "" && registry.VaultPathPrefix == ""
}

type databaseRegistrationClients struct {
	registry     *kanameauthority.RegistrationClient
	registration dborderowner.CheckDatabaseRegistration
	environment  func(context.Context, store.Address, time.Time) (bool, error)
	iam          *kanameauthority.EffectReader
	declarations []referencemeta.DatabaseOwnerPeer
}

func (c *databaseRegistrationClients) close() error {
	return errors.Join(c.registry.Close(), c.iam.Close())
}

func (r DatabaseRegistrationRuntime) open(server *tls.Config, peers []referencemeta.DatabaseOwnerPeer,
	timeout time.Duration,
) (*databaseRegistrationClients, error) {
	iam, _, _, err := r.IAM.load()
	if err != nil {
		return nil, err
	}
	descriptor, reg, err := r.Kaname.loadRegistration(iam.TLS)
	if err != nil {
		return nil, err
	}
	declarations, err := registeredDatabasePeers(server, reg, iam, peers)
	if err != nil {
		return nil, err
	}
	client, err := kanameauthority.OpenRegistration(descriptor, reg)
	if err != nil {
		return nil, err
	}
	registration, err := kanameregistry.NewDatabaseRegistration(client, r.Model, timeout)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	environment, err := kanameregistry.NewDatabaseEnvironmentRegistration(client, r.Model, timeout)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	checks, err := kanameauthority.OpenEffectReader(iam)
	if err != nil {
		return nil, errors.Join(err, client.Close())
	}
	return &databaseRegistrationClients{registry: client, registration: registration, environment: environment, iam: checks, declarations: declarations}, nil
}

// Both outbound clients can contact the same Kaname server. Distinct
// privileges require distinct caller identities. Never reuse an inbound
// caller's key as a client toward Kaname.
func registeredDatabasePeers(server *tls.Config, reg, iam kanameauthority.Peer, peers []referencemeta.DatabaseOwnerPeer) ([]referencemeta.DatabaseOwnerPeer, error) {
	invalid := errors.New("database metadata requires separate declaration, provisioner, verifier, server and Kaname client identities")
	if server == nil || reg.TLS == nil || iam.TLS == nil || len(server.Certificates) != 1 || len(reg.TLS.Certificates) != 1 || len(iam.TLS.Certificates) != 1 {
		return nil, invalid
	}
	reserved := []string{reg.PeerURI}
	if reg.PeerURI != iam.PeerURI {
		reserved = append(reserved, iam.PeerURI)
	}
	clients := []vaultRouteIdentity{
		{&server.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&reg.TLS.Certificates[0], x509.ExtKeyUsageClientAuth},
		{&iam.TLS.Certificates[0], x509.ExtKeyUsageClientAuth},
	}
	var declarations []referencemeta.DatabaseOwnerPeer
	var provisioner, verifier bool
	keys := make(map[[sha256.Size]byte]bool, len(peers))
	for _, peer := range peers {
		if peer.SPKISHA256 == ([sha256.Size]byte{}) || keys[peer.SPKISHA256] {
			return nil, invalid
		}
		keys[peer.SPKISHA256] = true
		reserved = append(reserved, peer.URI)
		switch peer.Role {
		case referencemeta.DatabaseDeclarationRole:
			declarations = append(declarations, peer)
		case referencemeta.DatabaseProvisionerRole:
			provisioner = true
		case referencemeta.DatabaseVerifierRole:
			verifier = true
		default:
			return nil, invalid
		}
	}
	if len(declarations) == 0 || !provisioner || !verifier || separateVaultRouteIdentities(reserved, clients) != nil {
		return nil, invalid
	}
	for _, identity := range clients {
		if keys[sha256.Sum256(identity.certificate.Leaf.RawSubjectPublicKeyInfo)] {
			return nil, invalid
		}
	}
	return declarations, nil
}

func (c *databaseRegistrationClients) metadata(r DatabaseRegistrationRuntime, scoped DatabaseMetadataScope,
	reader *dborderowner.MetadataReader, observe dborderowner.ObserveDatabaseBinding,
) (*dborderowner.MetadataAuthority, referencemeta.DatabaseOfferAuthority, error) {
	var approve dborderowner.ApproveDatabaseWorkload
	if r.ResolveWorkload == nil {
		var err error
		approve, err = dbordereffect.NewInstalledDatabaseApprover(scoped.Registry, r.Workloads, c.iam.CheckSubject)
		if err != nil {
			return nil, nil, err
		}
	} else {
		approve = resolveDatabaseWorkload(scoped.Registry, r.ResolveWorkload, c.iam.CheckSubject)
	}
	return reader.RegisteredMetadata(dborderowner.RegisteredDatabaseConfig{
		DeclarationPeers: c.declarations, Registration: c.registration, CheckSubject: c.iam.CheckSubject, Probe: scoped.Probe, MetadataOptions: scoped.Options,
	}, approve, observe)
}

func resolveDatabaseWorkload(registry dborderowner.Config, resolve DatabaseMetadataWorkloadResolver,
	check dborderowner.DatabaseSubjectCheck,
) dborderowner.ApproveDatabaseWorkload {
	return func(ctx context.Context, request referencemeta.DatabaseWorkloadCheck) (dborderowner.DatabaseWorkloadApproval, error) {
		var result dborderowner.DatabaseWorkloadApproval
		q := request.Query
		s := q.Scope
		logicalNamespace := registry.Vault.Namespace
		if registry.EnvironmentScoped {
			logicalNamespace = ""
		}
		if ctx == nil || ctx.Err() != nil || databaseMetadataWorkloadScope(s) != registry.Scope ||
			s.ClusterID != registry.ClusterID || s.VaultNamespace != logicalNamespace {
			return result, dborderowner.ErrUnavailable
		}
		profile, err := resolve(ctx, s)
		if errors.Is(err, dborderowner.ErrNotFound) && ctx.Err() == nil {
			now := time.Now().UTC()
			return dborderowner.DatabaseWorkloadApproval{Scope: s, ServiceAccountID: q.ServiceAccountID, ClientID: q.ClientID,
				PrepareSpecDigest: q.PrepareSpecDigest, MeasuredAt: now, ExpiresAt: now.Add(time.Second)}, nil
		}
		if err != nil || ctx.Err() != nil || profile.ComponentID != s.ComponentID || profile.ProfileID != s.ProfileID || profile.ProfileDigest != s.ProfileDigest {
			return result, dborderowner.ErrUnavailable
		}
		approve, err := dbordereffect.NewInstalledDatabaseApprover(registry, []dbordereffect.DatabaseComponentProfile{profile}, check)
		if err != nil {
			return result, err
		}
		return approve(ctx, request)
	}
}
