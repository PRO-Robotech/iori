// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const baoDatabaseControllerProfileEnv = "IORI_OPENBAO_DATABASE_CONTROLLER_PROFILE"

var errBaoDatabaseControllerProfile = errors.New("invalid OpenBao database controller profile")

type baoDatabaseControllerProfile struct {
	EnrollmentVersion    int                                 `json:"enrollmentVersion,omitempty"`
	InstallationID       string                              `json:"installationId"`
	VaultPathPrefix      string                              `json:"vaultPathPrefix"`
	OpenBaoServerSPKIPin string                              `json:"openBaoServerSpkiSha256"`
	CertManagerUID       string                              `json:"certManagerUid"`
	ProxyUID             string                              `json:"proxyUid"`
	Kubernetes           *DatabaseV2RuntimeKubernetes        `json:"kubernetes,omitempty"`
	Directory            baoDatabaseControllerDirectoryTLS   `json:"directory"`
	EnrollmentOrigin     string                              `json:"enrollmentOrigin,omitempty"`
	Scopes               []baoDatabaseControllerScopeProfile `json:"scopes,omitempty"`
	serverPin            [sha256.Size]byte
	enrollmentPin        [sha256.Size]byte
}

type baoDatabaseControllerDirectoryTLS struct {
	Origin                string `json:"origin"`
	PeerURI               string `json:"peerUri"`
	PeerSPKISHA256        string `json:"peerSpkiSha256"`
	CAFile                string `json:"caFile"`
	ClientCertificateFile string `json:"clientCertificateFile"`
	ClientKeyFile         string `json:"clientKeyFile"`
}

type baoDatabaseControllerScopeProfile struct {
	Address                fenceproof.Address                       `json:"address"`
	EnrollmentGeneration   string                                   `json:"enrollmentGeneration"`
	EnrollmentCertificates baoDatabaseControllerEnrollmentLeafFiles `json:"enrollmentCertificates"`
}

type baoDatabaseControllerEnrollmentLeafFiles struct {
	Provisioner      string `json:"provisioner"`
	AuthMountRead    string `json:"authMountRead"`
	RoleRead         string `json:"roleRead"`
	PolicyRead       string `json:"policyRead"`
	AccessorLookup   string `json:"accessorLookup"`
	BindingMountRead string `json:"bindingMountRead"`
}

func (p baoDatabaseControllerScopeProfile) scope(installation string) dborderowner.Scope {
	return dborderowner.Scope{InstallationID: installation, Address: store.Address(p.Address)}
}

// LoadBaoDatabasePlatformController is the optional database leg of the
// existing platform controller. Reload each projected profile before polling
// to pick up an installation-owned scope or a rotated directory credential.
func LoadBaoDatabasePlatformController() (func(context.Context) error, error) {
	path, enabled := os.LookupEnv(baoDatabaseControllerProfileEnv)
	if !enabled {
		return nil, nil
	}
	kind, err := configuredKindPKIProfile()
	if err != nil || kind != databaseKindPKIProfile || !databaseOfferMaterialPaths(path) {
		return nil, errBaoDatabaseControllerProfile
	}
	var cursor string
	return func(ctx context.Context) error {
		profile, err := readBaoDatabaseControllerProfile(path)
		if err != nil {
			return err
		}
		if profile.Kubernetes == nil {
			return errBaoDatabaseControllerProfile
		}
		if err := profile.resolveInstalledIdentity(ctx); err != nil {
			return err
		}
		return profile.reconcile(ctx, kind, &cursor)
	}, nil
}

func readBaoDatabaseControllerProfile(path string) (baoDatabaseControllerProfile, error) {
	var profile baoDatabaseControllerProfile
	raw, err := readProjected(path)
	if err != nil {
		return profile, errBaoDatabaseControllerProfile
	}
	if _, err := nativecreate.DecodeObject(raw); err != nil {
		return profile, errBaoDatabaseControllerProfile
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil || !profile.valid(path) {
		return baoDatabaseControllerProfile{}, errBaoDatabaseControllerProfile
	}
	return profile, nil
}

func (p *baoDatabaseControllerProfile) valid(profileFile string) bool {
	p.serverPin = baoDatabaseControllerPin(p.OpenBaoServerSPKIPin)
	directory := p.Directory
	peerPin := baoDatabaseControllerPin(directory.PeerSPKISHA256)
	probe := workloaddelivery.Reference{Path: p.VaultPathPrefix + "/db-" + strings.Repeat("0", 64), Version: "1"}
	const dataPrefix = databaseBindingMount + "/data/"
	projected := p.Kubernetes != nil
	if !jwsv1.ValidID(p.InstallationID) ||
		!strings.HasPrefix(p.VaultPathPrefix, dataPrefix) || p.VaultPathPrefix == dataPrefix || !probe.Valid() ||
		p.serverPin == ([sha256.Size]byte{}) || (!projected && (peerPin == ([sha256.Size]byte{}) || p.serverPin == peerPin)) ||
		!ownerhttp.ValidPeerURI(directory.PeerURI) {
		return false
	}
	origin, err := ioriclient.NormalizeOrigin(directory.Origin)
	if err != nil || directory.Origin != origin || origin == platformLoginOrigin {
		return false
	}
	paths := []string{profileFile, directory.CAFile, directory.ClientCertificateFile, directory.ClientKeyFile}
	certManager, proxy := p.CertManagerUID, p.ProxyUID
	if projected {
		return p.EnrollmentVersion == DatabaseEnrollmentKubernetesVersion && p.Scopes == nil &&
			p.EnrollmentOrigin == DatabaseEnrollmentDirectoryOrigin && directory.Origin != p.EnrollmentOrigin &&
			directory.PeerSPKISHA256 == "" && certManager == "" && proxy == "" && p.Kubernetes.Valid() &&
			databaseOfferMaterialPaths(append(paths, p.Kubernetes.CAFile, p.Kubernetes.TokenFile)...)
	}
	publicationIdentities := jwsv1.ValidJTI(certManager) && jwsv1.ValidJTI(proxy) && certManager != proxy
	switch p.EnrollmentVersion {
	case DatabaseEnrollmentKubernetesVersion:
		return p.Scopes == nil && (publicationIdentities || (certManager == "" && proxy == "")) && databaseOfferMaterialPaths(paths...)
	case 0, 1:
		if !publicationIdentities {
			return false
		}
	default:
		return false
	}
	seen := make(map[dborderowner.Scope]bool, len(p.Scopes))
	generations := make(map[string]bool, len(p.Scopes))
	for _, plan := range p.Scopes {
		scope := plan.scope(p.InstallationID)
		generation := plan.EnrollmentGeneration
		if !dborderbridge.ValidNativePublicationScope(scope) || !jwsv1.ValidJTI(generation) || seen[scope] || generations[generation] {
			return false
		}
		seen[scope] = true
		generations[generation] = true
		paths = append(paths, plan.EnrollmentCertificates.paths()...)
	}
	return databaseOfferMaterialPaths(paths...)
}

func (p *baoDatabaseControllerProfile) resolveInstalledIdentity(ctx context.Context) error {
	if p.Kubernetes == nil {
		return nil
	}
	peer, err := p.Kubernetes.IoriPin(ctx, DatabaseV2DirectoryPin)
	if err != nil || baoDatabaseControllerPin(peer) == p.serverPin {
		return dborderowner.ErrUnavailable
	}
	enrollment, err := p.Kubernetes.IoriPin(ctx, databaseV2EnrollmentAPIPin)
	p.enrollmentPin = baoDatabaseControllerPin(enrollment)
	if err != nil || p.enrollmentPin == ([sha256.Size]byte{}) || p.enrollmentPin == p.serverPin ||
		p.enrollmentPin == baoDatabaseControllerPin(peer) {
		return dborderowner.ErrUnavailable
	}
	certManager, err := p.Kubernetes.certManagerUID(ctx)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	proxy, err := p.Kubernetes.RoleUID(ctx, DatabaseCurrentBindingValues)
	if err != nil || certManager == proxy {
		return dborderowner.ErrUnavailable
	}
	p.Directory.PeerSPKISHA256, p.CertManagerUID, p.ProxyUID = peer, certManager, proxy
	return nil
}

func baoDatabaseControllerPin(encoded string) [sha256.Size]byte {
	var pin [sha256.Size]byte
	if len(encoded) != hex.EncodedLen(len(pin)) || strings.ToLower(encoded) != encoded {
		return pin
	}
	if _, err := hex.Decode(pin[:], []byte(encoded)); err != nil {
		return [sha256.Size]byte{}
	}
	return pin
}

func (p baoDatabaseControllerProfile) resolveEnrollment(ctx context.Context, confirmed DatabaseEnrollmentConfirmation) (DatabaseEnrollmentDesired, error) {
	var none DatabaseEnrollmentDesired
	scope, generation := confirmed.Scope, confirmed.EnrollmentGeneration
	if p.EnrollmentVersion == DatabaseEnrollmentKubernetesVersion {
		if ctx.Err() != nil || scope.InstallationID != p.InstallationID || !dborderbridge.ValidNativePublicationScope(scope) || !jwsv1.ValidJTI(generation) {
			return none, dborderowner.ErrDenied
		}
		return DatabaseEnrollmentDesired{Scope: scope, Generation: generation}, nil
	}
	for _, plan := range p.Scopes {
		if plan.scope(p.InstallationID) != scope || plan.EnrollmentGeneration != generation {
			continue
		}
		var certificates DatabaseEnrollmentCertificates
		outputs := [...]*string{&certificates.Provisioner, &certificates.AuthMountRead, &certificates.RoleRead,
			&certificates.PolicyRead, &certificates.AccessorLookup, &certificates.BindingMountRead}
		for i, path := range plan.EnrollmentCertificates.paths() {
			if ctx.Err() != nil {
				return none, dborderowner.ErrUnavailable
			}
			raw, err := readProjected(path)
			if err != nil || len(decodeKindPKIPEM(string(raw), "CERTIFICATE")) == 0 {
				return none, errBaoDatabaseControllerProfile
			}
			*outputs[i] = string(raw)
		}
		return DatabaseEnrollmentDesired{Scope: scope, Generation: generation, Certificates: certificates}, nil
	}
	return none, dborderowner.ErrDenied
}

func (f baoDatabaseControllerEnrollmentLeafFiles) paths() []string {
	return []string{f.Provisioner, f.AuthMountRead, f.RoleRead, f.PolicyRead, f.AccessorLookup, f.BindingMountRead}
}

func (p baoDatabaseControllerDirectoryTLS) transport() (ownerhttp.Config, error) {
	var none ownerhttp.Config
	ca, err := readProjected(p.CAFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	roots, err := openBaoCARoots(ca, time.Now())
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	certificatePEM, err := readProjected(p.ClientCertificateFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	keyPEM, err := readProjected(p.ClientKeyFile)
	defer clear(keyPEM)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return ownerhttp.Config{Origin: p.Origin, PeerURI: p.PeerURI, PeerSPKISHA256: baoDatabaseControllerPin(p.PeerSPKISHA256),
		RootCAs: roots, ClientCertificate: certificate}, nil
}
