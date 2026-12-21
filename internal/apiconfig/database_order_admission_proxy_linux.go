//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Only the proxy has the admission seed. The account, scope, workload identity
// and provider enrollment are never configured as static authorization.
type databaseAdmissionProfile struct {
	Audience string                        `json:"audience"`
	Proof    AssignmentDatabaseDecisionPin `json:"proof"`
	SeedFile string                        `json:"seedFile"`
}

type installedDatabaseAdmission struct {
	ingress                          *cnpgIngressAPI
	registry                         dborderbridge.InstallationRegistry
	directory                        databaseMetadataDirectory
	pin                              dborderproof.VerificationKey
	seedFile, audience, namespaceUID string
	writer                           func(context.Context, dborderowner.Scope) (dborderproof.Principal, time.Time, error)
	resolve                          func(context.Context, databaseMetadataDirectory, dborderowner.Scope) (DatabaseMetadataScope, error)
}

func (a installedDatabaseAdmission) key() (dborderproof.SigningKey, error) {
	private, err := loadEd25519SigningKey(a.seedFile, true)
	if err != nil {
		return dborderproof.SigningKey{}, dborderowner.ErrUnavailable
	}
	if !a.pin.PublicKey.Equal(private.Public().(ed25519.PublicKey)) {
		clear(private)
		return dborderproof.SigningKey{}, dborderowner.ErrDenied
	}
	return dborderproof.SigningKey{Issuer: a.pin.Issuer, KeyID: a.pin.KeyID, PrivateKey: private}, nil
}

// Bind every directory read, including WAL rechecks, to the same saved
// assignment. Resolution uses only the pre-publication writer profile.
func (a installedDatabaseAdmission) confirm(ctx context.Context, reg dborderbridge.InstallationRegistry,
	b dborderbridge.InstallationScopeBinding, physical vaultkv.Endpoint) (time.Time, error) {
	d := a.directory
	d.read = func(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		if scope != b.Scope {
			return nil, dborderowner.ErrDenied
		}
		return reg.ReadBoundTarget(ctx, b)
	}
	current, err := a.resolve(ctx, d, b.Scope)
	if current.Close != nil {
		defer current.Close()
	}
	if errors.Is(err, dborderowner.ErrNotFound) || errors.Is(err, dborderowner.ErrDenied) {
		return time.Time{}, nil
	}
	if err != nil || current.Confirm == nil || !databaseProviderCurrent(ctx, current.ValidUntil) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	profile := current.Registry
	if profile.Scope != b.Scope || !profile.EnvironmentScoped || profile.ClusterID != b.ClusterID ||
		profile.NamespaceUID != a.namespaceUID || profile.Vault != physical {
		return time.Time{}, nil
	}
	if err := current.Confirm(ctx); err != nil || !databaseProviderCurrent(ctx, current.ValidUntil) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return current.ValidUntil, nil
}

func (a installedDatabaseAdmission) permits(scope dborderowner.Scope) bool {
	return validDatabaseMetadataScope(scope) && scope.InstallationID == a.registry.InstallationID &&
		scope.Address.AccountID != a.registry.HomeAccountID
}

func (a installedDatabaseAdmission) Admit(ctx context.Context, source dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
	var none dborderowner.Admission
	reg, scope := a.registry, source.Key.Scope
	if ctx == nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	if !a.permits(scope) || source.ControllerSubjectID != "service_account:"+reg.ControllerID {
		return none, nil, dborderowner.ErrDenied
	}
	physical, err := a.directory.physicalVault(scope)
	if err != nil {
		return none, nil, err
	}
	reg.Targets = databaseScopeTarget(reg, scope, a.directory.read)
	if a.writer == nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	writer, observedUntil, err := a.writer(ctx, scope)
	if err != nil {
		return none, nil, err
	}
	if !time.Now().Before(observedUntil) {
		return none, nil, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, observedUntil)
	defer cancel()
	if writer.Name != "system:serviceaccount:prt-iori:iori-controller" || !jwsv1.ValidJTI(writer.UID) {
		return none, nil, dborderowner.ErrDenied
	}
	settings := dborderproof.Settings{Scope: scope, Audience: a.audience, ControllerSubjectID: "service_account:" + reg.ControllerID,
		CNPGWriter: writer, BindingWriter: writer, ClusterID: reg.ClusterID, NamespaceUID: a.namespaceUID, Vault: physical, EnvironmentScoped: true}
	key, err := a.key()
	if err != nil {
		return none, nil, err
	}
	defer clear(key.PrivateKey)
	config, err := dborderbridge.NewInstallationProviderAdmissionConfig(reg, settings, key, func(ctx context.Context, b dborderbridge.InstallationScopeBinding) (time.Time, error) {
		until, err := a.confirm(ctx, reg, b, physical)
		if err != nil || until.IsZero() {
			return time.Time{}, err
		}
		// A policy or service account can change while SQL/WAL confirms
		// the directory. Re-read the controller's observation before signing.
		current, currentUntil, err := a.writer(ctx, scope)
		if err != nil {
			return time.Time{}, err
		}
		if current != writer {
			return time.Time{}, dborderowner.ErrDenied
		}
		if currentUntil.Before(until) {
			until = currentUntil
		}
		if observedUntil.Before(until) {
			until = observedUntil
		}
		return until, nil
	})
	if err != nil {
		return none, nil, err
	}
	authority, err := dborderbridge.NewNativeAdmissionAuthority(config)
	if err != nil {
		return none, nil, err
	}
	return authority.Admit(ctx, source)
}

func (a installedDatabaseAdmission) mount(s *http.Server, peers []referencemeta.DatabaseOwnerPeer) error {
	if s == nil || s.Handler == nil || s.TLSConfig == nil || s.TLSConfig.VerifyConnection == nil || len(s.TLSConfig.Certificates) != 1 ||
		s.TLSConfig.Certificates[0].Leaf == nil || !ownerhttp.MatchesPeerURI(s.TLSConfig.Certificates[0].Leaf, installationProxyServerURI) {
		return dborderowner.ErrDenied
	}
	var caller referencemeta.DatabaseOwnerPeer
	proof, err := x509.MarshalPKIXPublicKey(a.pin.PublicKey)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	keyPin := sha256.Sum256(proof)
	if keyPin == sha256.Sum256(s.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo) {
		return dborderowner.ErrDenied
	}
	for _, peer := range peers {
		if peer.SPKISHA256 == keyPin {
			return dborderowner.ErrDenied
		}
		if peer.Role == referencemeta.DatabaseProvisionerRole {
			if caller.URI != "" || peer.URI != installationControllerProxyURI || peer.SPKISHA256 == ([sha256.Size]byte{}) {
				return dborderowner.ErrDenied
			}
			caller = peer
		}
	}
	if caller.URI == "" {
		return dborderowner.ErrDenied
	}
	base, issue := s.Handler, scopedDatabaseOrderAdmissionHandler(a.permits, a)
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		network := a.ingress != nil && r.URL.Path == cnpgIngressAPIPath
		if r.URL.Path != databaseOrderAdmissionPath && !network {
			base.ServeHTTP(w, r)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(caller.URI, caller.SPKISHA256, r.TLS) {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if network {
			a.ingress.ServeHTTP(w, r)
			return
		}
		issue.ServeHTTP(w, r)
	})
	return nil
}

func (p databaseAdmissionProfile) open(o *nativeWorkloadObservation, d databaseMetadataDirectory,
	q *databaseQualificationIssuerEnrollment, leaseKeyFile string, readProfile readInstalledCNPGProfile) (installedDatabaseAdmission, error) {
	var none installedDatabaseAdmission
	if readProfile == nil || q == nil || o == nil || d.wal == nil || d.read == nil || d.provider == nil || !jwsv1.ValidID(p.Audience) ||
		!distinctAssignmentDatabaseFiles([]string{q.CNPGFile, q.ApprovalSeedFile, q.Read.CapturePublicKeyFile, leaseKeyFile}, p.SeedFile, p.Proof.PublicKeyFile) {
		return none, dborderowner.ErrInvalid
	}
	cnpg, err := loadPublishedAssignmentDatabaseCNPG(q.CNPGFile)
	if err != nil {
		return none, err
	}
	pin, err := p.Proof.load()
	if err != nil {
		return none, err
	}
	if pin.PublicKey.Equal(cnpg.approvalKey) {
		return none, dborderowner.ErrDenied
	}
	for _, path := range []string{q.Read.CapturePublicKeyFile, leaseKeyFile} {
		other, err := loadD5LeasePublicKey(path)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		if pin.PublicKey.Equal(other) {
			return none, dborderowner.ErrDenied
		}
	}
	reg := dborderbridge.InstallationRegistry{InstallationID: o.installation, ControllerID: q.ControllerID, HomeAccountID: q.HomeAccountID,
		ClusterID: o.cluster, VaultAudience: o.profile.VaultAudience,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: d.targetID, ComponentID: d.component, RequiredPlatforms: []string{"linux/amd64"}}}
	a := installedDatabaseAdmission{registry: reg, directory: d, pin: pin, seedFile: p.SeedFile, audience: p.Audience, namespaceUID: cnpg.file.Kubernetes.NamespaceUID,
		resolve: func(ctx context.Context, d databaseMetadataDirectory, s dborderowner.Scope) (DatabaseMetadataScope, error) {
			return d.resolve(ctx, s)
		},
		writer: func(ctx context.Context, s dborderowner.Scope) (dborderproof.Principal, time.Time, error) {
			ns := cnpg.namespace(s, reg.ClusterID)
			profile, until, err := readProfile(ctx, ns)
			if err != nil {
				return dborderproof.Principal{}, time.Time{}, err
			}
			if profile.Namespace != ns {
				return dborderproof.Principal{}, time.Time{}, dborderowner.ErrDenied
			}
			return dborderproof.Principal{Name: profile.Writer.Username, UID: profile.Writer.UID}, until, nil
		},
	}
	key, err := a.key()
	if err != nil {
		return none, err
	}
	clear(key.PrivateKey)
	return a, nil
}
