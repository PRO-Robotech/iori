//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentDatabaseEnrollmentReportReader struct {
	version                                  int
	installation                             string
	projection                               kindidentity.DatabaseOfferReadConfig
	client                                   MTLS
	readerTokenFile, profileFile, issuerFile string
	confirm                                  kindidentity.BaoDatabaseEnrollmentConfirmationSource
}

func (r assignmentDatabaseEnrollmentReportReader) observe(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentReportReadback, error) {
	if ctx == nil || ctx.Err() != nil {
		return DatabaseEnrollmentReportReadback{}, dborderowner.ErrUnavailable
	}
	if r.confirm == nil || scope.InstallationID != r.installation || !dborderbridge.ValidNativePublicationScope(scope) || !jwsv1.ValidJTI(generation) {
		return DatabaseEnrollmentReportReadback{}, dborderowner.ErrDenied
	}
	switch r.version {
	case kindidentity.DatabaseEnrollmentKubernetesVersion:
		login, err := r.login()
		if err != nil {
			return DatabaseEnrollmentReportReadback{}, err
		}
		return observeOpenBaoDatabaseEnrollment(ctx, scope, generation, r.confirm, login.ReadKubernetesEnrollment)
	case 0, 1:
	default:
		return DatabaseEnrollmentReportReadback{}, dborderowner.ErrDenied
	}
	cfg, err := r.load()
	if err != nil {
		return DatabaseEnrollmentReportReadback{}, err
	}
	observer, err := NewOpenBaoDatabaseEnrollmentReportObserver(cfg)
	if err != nil {
		return DatabaseEnrollmentReportReadback{}, dborderowner.ErrUnavailable
	}
	return observer(ctx, scope, generation)
}

// Re-read the public server pin for every report and writer probe. Kubernetes
// enrollment opens the CA and audience-bound JWT during the native read.
func (r assignmentDatabaseEnrollmentReportReader) login() (kindidentity.DatabaseEnrollmentObserverLogin, error) {
	var none kindidentity.DatabaseEnrollmentObserverLogin
	profile, err := readMaterial(r.profileFile, kindidentity.OpenBaoAuthorizationProfileLimit, false)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	pin, err := kindidentity.OpenBaoAuthorizationServerSPKI(profile, r.installation)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	login := kindidentity.DatabaseEnrollmentObserverLogin{
		OpenBaoOrigin: r.projection.OpenBaoOrigin, OpenBaoCAFile: r.projection.OpenBaoCAFile,
		KubernetesTokenFile: r.projection.KubernetesTokenFile, ReaderTokenFile: r.readerTokenFile,
		PodName: r.projection.PodName, PodUID: r.projection.PodUID, ServerSPKISHA256: pin,
	}
	return login, nil
}

func (r assignmentDatabaseEnrollmentReportReader) load() (OpenBaoDatabaseEnrollmentReportObserverConfig, error) {
	var none OpenBaoDatabaseEnrollmentReportObserverConfig
	login, err := r.login()
	if err != nil {
		return none, err
	}
	root, err := readMaterial(r.projection.OpenBaoCAFile, maxCertificateSize, false)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return none, dborderowner.ErrUnavailable
	}
	issuer, err := readMaterial(r.issuerFile, maxCertificateSize, false)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	pair, err := loadAdmissionKeyPair(r.client.CertificateFile, r.client.KeyFile)
	if err != nil || !ownerhttp.MatchesPeerURI(pair.Leaf, managedControllerURI) ||
		len(pair.Leaf.ExtKeyUsage) != 1 || pair.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(pair.Leaf.UnknownExtKeyUsage) != 0 {
		return none, dborderowner.ErrUnavailable
	}
	return OpenBaoDatabaseEnrollmentReportObserverConfig{
		InstallationID: r.installation, Confirm: r.confirm,
		OpenBao: dbordereffect.OpenBaoDatabaseEnrollmentReaderConfig{
			Origin: login.OpenBaoOrigin, RootCAs: roots, ClientCertificate: pair,
			ServerSPKISHA256: login.ServerSPKISHA256, ReadCredential: login.ReadCredential,
		},
		TrustAnchors: map[string]string{"root.crt": string(root), "d5-binding-client.ca.crt": string(issuer)},
	}, nil
}
