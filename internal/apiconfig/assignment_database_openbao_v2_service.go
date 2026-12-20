// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentOpenBaoV2AuthorityProfile struct {
	Version                 int                `json:"version"`
	Listen                  ControllerListener `json:"listen"`
	PeerURI                 string             `json:"peerUri"`
	PeerSPKISHA256          string             `json:"peerSpkiSha256,omitempty"`
	PeerSPKISHA256File      string             `json:"peerSpkiSha256File,omitempty"`
	InstallationID          string             `json:"installationId"`
	OpenBaoServerSPKISHA256 string             `json:"openBaoServerSpkiSha256"`
	OpenBaoCAFile           string             `json:"openBaoCAFile"`
	KubernetesTokenFile     string             `json:"kubernetesTokenFile"`
	AudienceTokenFile       string             `json:"audienceTokenFile"`
	ActorUID                string             `json:"actorUid"`
	GrantPublicKeyFile      string             `json:"grantPublicKeyFile"`
}

type assignmentOpenBaoV2PlatformProfile struct {
	Version                   int                                      `json:"version"`
	InstallationID            string                                   `json:"installationId"`
	OpenBaoServerSPKISHA256   string                                   `json:"openBaoServerSpkiSha256"`
	Directory                 ReadOwner                                `json:"directory"`
	GrantPublicKeyFile        string                                   `json:"grantPublicKeyFile"`
	GrantSeedFile             string                                   `json:"grantSeedFile"`
	EnrollmentLeaseSeedFile   string                                   `json:"enrollmentLeaseSeedFile"`
	EnrollmentLeasePublicFile string                                   `json:"enrollmentLeasePublicFile"`
	AuditDeviceEpoch          string                                   `json:"auditDeviceEpoch"`
	Kubernetes                kindidentity.DatabaseV2RuntimeKubernetes `json:"kubernetes"`
}

// OpenAssignmentDatabaseOpenBaoV2Authority opens the values or metadata
// credential port in the independently enrolled role owner.
func OpenAssignmentDatabaseOpenBaoV2Authority(ctx context.Context, path string, purpose kindidentity.DatabaseCurrentBindingPurpose) (
	*http.Server, error,
) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	switch purpose {
	case kindidentity.DatabaseCurrentBindingValues, kindidentity.DatabaseCurrentBindingMetadata:
	default:
		return nil, dborderowner.ErrInvalid
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var cfg assignmentOpenBaoV2AuthorityProfile
	if err := decodeStrictJSON(raw, &cfg, "OpenBao V2 authority profile"); err != nil {
		return nil, err
	}
	peerPin, err := assignmentDatabaseOpenBaoV2Pin(cfg.PeerSPKISHA256, cfg.PeerSPKISHA256File)
	serverPin, pinErr := ownerFingerprint(cfg.OpenBaoServerSPKISHA256)
	if err != nil || pinErr != nil || peerPin == ([sha256.Size]byte{}) || serverPin == ([sha256.Size]byte{}) || serverPin == peerPin ||
		cfg.Version != 1 || !jwsv1.ValidID(cfg.InstallationID) || !ownerhttp.ValidPeerURI(cfg.PeerURI) || (cfg.ActorUID != "" && !jwsv1.ValidJTI(cfg.ActorUID)) ||
		!distinctAssignmentDatabaseFiles(nil, path, cfg.OpenBaoCAFile, cfg.KubernetesTokenFile, cfg.AudienceTokenFile, cfg.GrantPublicKeyFile,
			cfg.Listen.CertificateFile, cfg.Listen.KeyFile, cfg.Listen.ClientCAFile) {
		return nil, dborderowner.ErrInvalid
	}
	podName, podUID := os.Getenv("IORI_OPENBAO_V2_POD_NAME"), os.Getenv("IORI_OPENBAO_V2_POD_UID")
	if podName == "" || !jwsv1.ValidJTI(podUID) {
		return nil, dborderowner.ErrInvalid
	}
	public, err := loadD5LeasePublicKey(cfg.GrantPublicKeyFile)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	server, err := ownerListener(cfg.Listen, "OpenBao V2 authority", dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() == cfg.PeerURI ||
		!ownerhttp.ValidPeerURI(leaf.URIs[0].String()) || !ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == peerPin || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == serverPin {
		return nil, dborderowner.ErrDenied
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if !databaseOwnerPeerIdentity(cfg.PeerURI, peerPin, &state) || !ownerhttp.PeerValidAt(state, time.Now()) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	login := kindidentity.DatabaseCurrentBindingLogin{Purpose: purpose, ActorUID: cfg.ActorUID, Projection: kindidentity.DatabaseOfferReadConfig{
		OpenBaoOrigin: databaseOpenBaoOrigin, OpenBaoCAFile: cfg.OpenBaoCAFile, KubernetesTokenFile: cfg.KubernetesTokenFile,
		OfferTokenFile: cfg.AudienceTokenFile, PodName: podName, PodUID: podUID}}
	consumer := newAssignmentOpenBaoV2GrantConsumer(purpose, cfg.InstallationID, serverPin, public,
		func(ctx context.Context, target kindidentity.DatabaseCurrentBindingTarget, uid string, until time.Time) (dbordereffect.OpenBaoBindingNativeRequestCredential, error) {
			if login.ActorUID != "" && uid != login.ActorUID {
				return dbordereffect.OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
			}
			projected := login
			projected.ActorUID = uid
			return projected.Login(ctx, target, until)
		})
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	server.SetKeepAlivesEnabled(false)
	server.Handler = assignmentOpenBaoV2AuthorityHandler(cfg.PeerURI, peerPin, consumer)
	return server, nil
}

// OpenAssignmentDatabaseOpenBaoV2Platform loads the existing platform
// controller's directory reconciler. It opens no serving endpoint.
func OpenAssignmentDatabaseOpenBaoV2Platform(ctx context.Context, path string) (func(context.Context) error, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var p assignmentOpenBaoV2PlatformProfile
	if err := decodeStrictJSON(raw, &p, "OpenBao V2 platform profile"); err != nil {
		return nil, nil, err
	}
	serverPin, err := ownerFingerprint(p.OpenBaoServerSPKISHA256)
	if err != nil || serverPin == ([sha256.Size]byte{}) || p.Version != 1 || !jwsv1.ValidID(p.InstallationID) ||
		p.Directory.Origin != kindidentity.DatabaseEnrollmentDirectoryOrigin || p.Directory.PeerURI != kindidentity.DatabaseEnrollmentDirectoryServerURI ||
		!jwsv1.ValidJTI(p.AuditDeviceEpoch) || !p.Kubernetes.Valid() ||
		!distinctAssignmentDatabaseFiles(nil, path, p.GrantPublicKeyFile, p.GrantSeedFile, p.EnrollmentLeaseSeedFile, p.EnrollmentLeasePublicFile,
			p.Directory.TLS.CAFile, p.Directory.TLS.CertificateFile, p.Directory.TLS.KeyFile, p.Kubernetes.CAFile, p.Kubernetes.TokenFile) {
		return nil, nil, dborderowner.ErrInvalid
	}
	transport, _, err := loadV2ControllerEndpoint(p.Directory, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		return nil, nil, err
	}
	fingerprint, err := p.Kubernetes.IoriPin(ctx, kindidentity.DatabaseEnrollmentAPIServerPin)
	if err != nil {
		return nil, nil, err
	}
	peer, err := ownerFingerprint(fingerprint)
	if err != nil || peer == ([sha256.Size]byte{}) || peer == serverPin {
		return nil, nil, dborderowner.ErrDenied
	}
	transport.PeerSPKISHA256 = peer
	grantSeed, grantPublic, err := loadD5LeaseSigningKey(p.GrantSeedFile, p.GrantPublicKeyFile)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	defer clear(grantSeed)
	leaseSeed, leasePublic, err := loadD5LeaseSigningKey(p.EnrollmentLeaseSeedFile, p.EnrollmentLeasePublicFile)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	defer clear(leaseSeed)
	if grantPublic.Equal(leasePublic) {
		return nil, nil, dborderowner.ErrDenied
	}
	verify, stop, err := kindidentity.NewBaoDatabaseCurrentBindingVerifier()
	if err != nil {
		return nil, nil, err
	}
	s := &assignmentOpenBaoV2Authority{directory: transport, auditEpoch: p.AuditDeviceEpoch, installation: p.InstallationID, readWriterUID: p.Kubernetes.WriterUID,
		server: serverPin, verify: verify, grant: ed25519.NewKeyFromSeed(grantSeed), lease: ed25519.NewKeyFromSeed(leaseSeed)}
	s.readValuesUID = func(ctx context.Context) (string, error) {
		return p.Kubernetes.RoleUID(ctx, kindidentity.DatabaseCurrentBindingValues)
	}
	return s.reconcile, func() {
		stop()
		clear(s.grant)
		clear(s.lease)
	}, nil
}
