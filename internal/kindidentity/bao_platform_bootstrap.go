// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const platformBootstrapDir = "/var/run/iori/openbao-bootstrap"

// ReconcileOpenBaoBootstrap owns initialisation and the first public PKI
// publication. A controller restart checks the original storage and replays
// only the idempotent public login publication. The local OpenBao hook owns
// unsealing an already commissioned store after a server restart.
func ReconcileOpenBaoBootstrap(ctx context.Context, kubernetesOrigin string) error {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return err
	}
	nativeJobs, err := ConfiguredNativeJobs()
	if err != nil {
		return err
	}
	metrics, err := configuredMetricsRegistry()
	if err != nil {
		return err
	}
	api, err := openPlatformAPIOrigin(kubernetesOrigin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()

	source, err := api.readPublicTrust(ctx, trustManagerPublicMap)
	if err != nil {
		return err
	}
	if err := requireTrustManagerProfile(source, profile); err != nil {
		return err
	}
	var installedIssuer string
	if source.Immutable {
		if err := validateTrustManagerPKI(source, profile); err != nil {
			return err
		}
		installedIssuer = source.Data["openbao-server.ca.crt"]
	} else if len(source.Data) != 0 || source.Metadata.Annotations[trustManagerPKIUID] != "" ||
		source.Metadata.Annotations[trustManagerPKIDigest] != "" {
		return errors.New("unexpected contents in the reserved OpenBao public CA catalogue")
	}
	// Before sys/init the mounted leaf and its approved request are
	// mandatory. A commissioned store can outlive the cert-manager SA or
	// its old request. If that proof is unavailable, authorize only the
	// working chain from the sealed catalogue, never the bootstrap pin.
	leaf, proof, err := api.currentBootstrapPin(ctx, platformBootstrapDir+"/"+bootstrapPublicFile, time.Now())
	if err != nil && installedIssuer == "" {
		return err
	}
	if err := api.reconcilePlatformTrustBundles(ctx, profile); err != nil {
		return err
	}
	if leaf != nil {
		if err := proof.confirm(ctx, api); err != nil {
			return err
		}
	}
	bao, err := openBootstrapListener(platformLoginOrigin, leaf, installedIssuer)
	if err != nil {
		return err
	}
	defer bao.http.CloseIdleConnections()
	// Only the first platform bootstrap gets a bounded second connection
	// attempt. Keep the listener name, root pool and end-to-end deadline.
	if !source.Immutable {
		transport := bao.http.Transport.(*http.Transport)
		tlsDialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: apiTimeout}, Config: transport.TLSClientConfig}
		transport.DialTLSContext = bootstrapTLSDial(tlsDialer.DialContext)
	}

	err = bao.start(ctx, api, func() (initialSetup, error) {
		if source.Immutable {
			return nil, errors.New("refusing to initialize storage behind an existing OpenBao public CA catalogue")
		}
		if err := proof.confirm(ctx, api); err != nil {
			return nil, err
		}
		return platformInitialSetup(bao, api, profile, nativeJobs, metrics)
	})
	if err != nil {
		return err
	}

	pki, err := api.readPublicTrust(ctx, trustManagerPublicMap)
	if err != nil {
		return err
	}
	if pki.Metadata.UID != source.Metadata.UID {
		return errors.New("the OpenBao public CA catalogue was replaced during bootstrap")
	}
	if err := requireTrustManagerProfile(pki, profile); err != nil {
		return err
	}
	return api.publishPlatformLogin(ctx, pki, profile)
}

func (api *kubernetesAPI) currentBootstrapPin(ctx context.Context, path string, now time.Time) (*x509.Certificate, certificatePublicationProof, error) {
	leaf, err := readBootstrapLeaf(path, now)
	if err != nil {
		return nil, certificatePublicationProof{}, err
	}
	proof, err := api.verifyBootstrapCertificate(ctx, leaf, now)
	if err != nil {
		return nil, certificatePublicationProof{}, err
	}
	return leaf, proof, nil
}

func readBootstrapLeaf(path string, now time.Time) (*x509.Certificate, error) {
	raw, err := readProjected(path)
	if err != nil {
		return nil, errors.New("missing projected OpenBao bootstrap server certificate")
	}
	return OpenBaoBootstrapCertificate(raw, now)
}

// The local restart hook and fresh bootstrap pin only the projected server.
// A commissioned installation may already serve its working chain on :8200.
// In that case trust only the sealed serving issuer for this second path.
func openBootstrapListener(origin string, leaf *x509.Certificate, installedIssuer string) (baoClient, error) {
	roots := x509.NewCertPool()
	var issuer *x509.Certificate
	if installedIssuer != "" {
		if origin != platformLoginOrigin {
			return baoClient{}, errors.New("OpenBao loopback requires the exact bootstrap certificate")
		}
		var err error
		issuer, err = trustedKindCA(installedIssuer, "Iori Kind openbao-server CA", kindPKICATTL, 0, time.Now())
		if err != nil {
			return baoClient{}, err
		}
		roots.AddCert(issuer)
	}
	if leaf != nil {
		roots.AddCert(leaf)
	} else if issuer == nil {
		return baoClient{}, errors.New("OpenBao bootstrap requires a verified certificate")
	}
	bao := openBaoListener(origin, roots)
	transport := bao.http.Transport.(*http.Transport)
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		peers := state.PeerCertificates
		if leaf != nil && len(peers) == 1 && peers[0].Equal(leaf) {
			return nil
		}
		if issuer != nil && len(peers) == 2 && peers[1].Equal(issuer) && peers[0].CheckSignatureFrom(issuer) == nil {
			return nil
		}
		return errors.New("unexpected OpenBao bootstrap TLS peer")
	}
	return bao, nil
}

func openPlatformListener() (baoClient, error) {
	ca, err := readProjected(foundationRoleWriterCAFile)
	if err != nil {
		return baoClient{}, errors.New("missing OpenBao platform TLS trust root")
	}
	roots, err := openBaoCARoots(ca, time.Now())
	if err != nil {
		return baoClient{}, err
	}
	return openBaoListener(platformLoginOrigin, roots), nil
}

func openBaoListener(origin string, roots *x509.CertPool) baoClient {
	client := newAPIClient(roots, OpenBaoServerName)
	client.Timeout = 20 * time.Second
	return baoClient{origin, client}
}

// Establish a fresh TLS connection at most twice. The HTTP transport receives
// a connection only after both dialing and server authentication succeeded.
// No HTTP request (especially init, unseal or key generation) is replayed here.
func bootstrapTLSDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		var failure net.Error
		if err == nil || ctx.Err() != nil || !errors.As(err, &failure) || !failure.Timeout() {
			return conn, err
		}
		return dial(ctx, network, address)
	}
}

func platformInitialSetup(bao baoClient, api *kubernetesAPI, profile kindPKIProfile, nativeJobs bool, metrics *baoMetricsRegistry) (initialSetup, error) {
	kubernetesCA, err := readProjected(caPath)
	if err != nil {
		return nil, errors.New("missing Kubernetes trust for OpenBao")
	}
	plan, err := installationFoundationPlanWithMetrics(string(kubernetesCA), profile, nativeJobs, metrics)
	if err != nil {
		return nil, err
	}
	managedHTTPSZone := kindManagedHTTPSHostSuffix()
	if !kindRouteDNSZone(managedHTTPSZone) {
		return nil, errors.New("invalid managed HTTPS DNS zone for OpenBao bootstrap")
	}
	return func(ctx context.Context, token string) error {
		if err := bao.configure(ctx, plan, token); err != nil {
			return err
		}
		if metrics != nil {
			if err := metrics.initialize(ctx, bao, token); err != nil {
				return err
			}
		}
		if nativeJobs {
			if _, err := bao.initializeNativeJobSigning(ctx, token); err != nil {
				return err
			}
		}
		if profile == databaseKindPKIProfile || profile == fullKindPKIProfile {
			store := platformsecrets.NewHTTPStore(bao.http, bao.origin, token)
			if _, err := platformsecrets.EnsureD5LeaseKey(ctx, store, platformsecrets.ModeBootstrap); err != nil {
				return err
			}
		}
		if profile == databaseKindPKIProfile {
			if err := bao.configureDatabaseBindingAudit(ctx, token); err != nil {
				return err
			}
			material, err := bao.initializeDatabaseV2Materials(ctx, token)
			if err != nil {
				return err
			}
			if err := api.sealPublicTrust(ctx, databaseV2PublicMap, material, nil); err != nil {
				return err
			}
		}
		anchors, err := bao.prepareKindPKI(ctx, token, profile, nativeJobs)
		if err != nil {
			return err
		}
		if err := bao.prepareDatabaseDataPKIDelegation(ctx, token, anchors); err != nil {
			return err
		}
		if err := bao.provisionApplications(ctx, token, anchors, profile); err != nil {
			return err
		}
		if err := bao.prepareKindManagedHTTPS(ctx, token, string(kubernetesCA), anchors, managedHTTPSZone); err != nil {
			return err
		}
		if err := bao.prepareDatabaseEnrollmentDelegationIssuer(ctx, token, string(kubernetesCA)); err != nil {
			return err
		}
		return api.publishTrustManagerPKI(ctx, anchors, profile)
	}, nil
}
