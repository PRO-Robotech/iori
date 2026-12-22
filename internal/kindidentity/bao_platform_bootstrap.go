// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	platformBootstrapDir = "/var/run/iori/openbao-bootstrap"
	platformBootstrapCA  = platformBootstrapDir + "/ca.crt"
)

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

	// Confirm the cert-manager object and the mounted public pair before
	// allowing the first sys/init. No bootstrap Job or Secret GET is needed.
	now := time.Now()
	leaf, err := verifyBootstrapTLS(platformBootstrapDir, now)
	if err != nil {
		return err
	}
	if err := api.verifyBootstrapCertificate(ctx, leaf, now); err != nil {
		return err
	}
	source, err := api.readPublicTrust(ctx, trustManagerPublicMap)
	if err != nil {
		return err
	}
	if err := requireTrustManagerProfile(source, profile); err != nil {
		return err
	}
	var installedRoot string
	if source.Immutable {
		if err := validateTrustManagerPKI(source, profile); err != nil {
			return err
		}
		installedRoot = source.Data["root.crt"]
	} else if len(source.Data) != 0 || source.Metadata.Annotations[trustManagerPKIUID] != "" ||
		source.Metadata.Annotations[trustManagerPKIDigest] != "" {
		return errors.New("unexpected contents in the reserved OpenBao public CA catalogue")
	}
	if err := api.reconcilePlatformTrustBundles(ctx, profile); err != nil {
		return err
	}
	bao, err := openBootstrapListener(platformLoginOrigin, platformBootstrapCA, installedRoot)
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

func openBootstrapListener(origin, caFile, installedRoot string) (baoClient, error) {
	ca, err := readProjected(caFile)
	if err != nil {
		return baoClient{}, errors.New("missing OpenBao bootstrap TLS trust root")
	}
	if installedRoot != "" {
		ca = append(append(ca, '\n'), installedRoot...)
	}
	roots, err := openBaoCARoots(ca, time.Now())
	if err != nil {
		return baoClient{}, err
	}
	client := newAPIClient(roots, OpenBaoServerName)
	client.Timeout = 20 * time.Second
	return baoClient{origin, client}, nil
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
