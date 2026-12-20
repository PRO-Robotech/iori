//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentDatabaseEnrollmentReportReader struct {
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

// Every report and writer read opens the current public trust and controller
// identity. The native observer checks the assignment before using the login.
func (r assignmentDatabaseEnrollmentReportReader) load() (OpenBaoDatabaseEnrollmentReportObserverConfig, error) {
	var none OpenBaoDatabaseEnrollmentReportObserverConfig
	profile, err := readMaterial(r.profileFile, kindidentity.OpenBaoAuthorizationProfileLimit, false)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	pin, err := kindidentity.OpenBaoAuthorizationServerSPKI(profile, r.installation)
	if err != nil {
		return none, dborderowner.ErrUnavailable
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
	login := kindidentity.DatabaseEnrollmentObserverLogin{
		OpenBaoOrigin: r.projection.OpenBaoOrigin, OpenBaoCAFile: r.projection.OpenBaoCAFile,
		KubernetesTokenFile: r.projection.KubernetesTokenFile, ReaderTokenFile: r.readerTokenFile,
		PodName: r.projection.PodName, PodUID: r.projection.PodUID, ServerSPKISHA256: pin,
	}
	return OpenBaoDatabaseEnrollmentReportObserverConfig{
		InstallationID: r.installation, Confirm: r.confirm,
		OpenBao: dbordereffect.OpenBaoDatabaseEnrollmentReaderConfig{
			Origin: login.OpenBaoOrigin, RootCAs: roots, ClientCertificate: pair,
			ServerSPKISHA256: pin, ReadCredential: login.ReadCredential,
		},
		TrustAnchors: map[string]string{"root.crt": string(root), "d5-binding-client.ca.crt": string(issuer)},
	}, nil
}
