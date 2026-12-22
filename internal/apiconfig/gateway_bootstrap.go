// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	gatewayEnrollmentDir        = "/var/run/iori/portal-enrollment"
	gatewayEnrollmentKubernetes = "/var/run/iori/kind-identity/kubernetes"
	gatewayEnrollmentIssuer     = "https://kaname.prt-kaname.svc.cluster.local:9096"
	gatewayEnrollmentIdentity   = "https://kaname.prt-kaname.svc.cluster.local:9098/iam/v1/me"
	gatewayEnrollmentPeer       = "kaname-internal.prt-kaname.svc.cluster.local:9091"
	gatewayEnrollmentPeerURI    = "spiffe://kaname.local/ns/prt-kaname/sa/kaname"
	gatewayEnrollmentCA         = "/var/run/iori/consumer-ca/kaname-server.ca.crt"
	// After the bootstrap actor is prepared, allow for Kaname Create and
	// Get (20s each), the receipt and KV requests (up to fourteen at 5s),
	// and time to persist the only available copy of the client secret.
	gatewayEnrollmentPublishBudget = 2 * time.Minute
)

var errGatewayOAuthWindow = errors.New("insufficient time to publish the gateway OAuth client")

type gatewayEnrollmentProfile struct {
	purpose        platformsecrets.OAuthEnrollmentPurpose
	origin         string
	audience       string
	selectAudience bool
}

var gatewayEnrollmentProfiles = [...]gatewayEnrollmentProfile{
	{platformsecrets.OAuthPrimary, "https://iori-api.prt-iori.svc.cluster.local", "https://iori-api.prt-iori.svc.cluster.local", false},
	{platformsecrets.OAuthRegistration, "https://iori-registration-login.prt-iori.svc.cluster.local", gatewayEnrollmentIssuer, true},
	{platformsecrets.OAuthVault, "https://iori-vault-portal.prt-iori.svc.cluster.local", "https://openbao.prt-openbao.svc.cluster.local:8200", true},
}

// ReconcileGatewayOAuth enrolls the configured clients after their
// Helm receipt reservations become visible. The OpenBao platform controller
// alone can write those receipts and create the corresponding KV records.
func ReconcileGatewayOAuth(ctx context.Context, origin string) error {
	profiles, err := configuredGatewayOAuthProfiles()
	if err != nil {
		return err
	}
	delivery, err := gatewayOAuthDelivery(origin)
	if err != nil {
		return err
	}
	// Check every reservation before attempting Kaname Create. Give
	// unwritten receipts the attempt budget before verifying sealed ones.
	pending, err := pendingGatewayOAuthReceipts(ctx, delivery, profiles, kubeobserve.ReadSealedOAuthPortalClient)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		pending = profiles
	}
	for _, profile := range pending {
		if err := reconcileGatewayOAuthProfile(ctx, delivery, profile); err != nil {
			return fmt.Errorf("gateway %s OAuth: %w", profile.purpose, err)
		}
	}
	pending, err = pendingGatewayOAuthReceipts(ctx, delivery, profiles, kubeobserve.ReadSealedOAuthPortalClient)
	if err == nil && len(pending) != 0 {
		return kubeobserve.ErrPortalOAuthReceiptPending
	}
	return err
}

func configuredGatewayOAuthProfiles() ([]gatewayEnrollmentProfile, error) {
	origin, enabled := os.LookupEnv(cliportal.BrowserOriginEnv)
	if !enabled {
		return gatewayEnrollmentProfiles[:], nil
	}
	if origin != cliportal.KindBrowserOrigin {
		return nil, errors.New("invalid gateway browser OAuth origin")
	}
	return append(gatewayEnrollmentProfiles[:], gatewayEnrollmentProfile{
		purpose: platformsecrets.OAuthBrowser, origin: origin, audience: cliportal.KindBrowserAudience, selectAudience: true,
	}), nil
}

func reconcileGatewayOAuthProfile(ctx context.Context, delivery kubeobserve.PortalEnrollmentConfig, profile gatewayEnrollmentProfile) error {
	store, until, close, err := kindidentity.OpenGatewayOAuthWriter(ctx, profile.purpose)
	if err != nil {
		return err
	}
	defer close()
	attempt, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	config := gatewayOAuthConfig(delivery, profile)
	registrar := portalEnrollmentConfig{
		IdentityURL: gatewayEnrollmentIdentity, Issuer: gatewayEnrollmentIssuer,
		BootstrapAudience: gatewayEnrollmentIssuer, IdentityCAFile: gatewayEnrollmentCA, SelectAudience: profile.selectAudience,
		Mint: gatewayEnrollmentTLSPeer("mint"), Edge: gatewayEnrollmentTLSPeer("edge"),
	}
	registrar.Kubernetes.Namespace = config.Namespace
	_, err = kubeobserve.ReconcileOpenBaoPortalClient(attempt, config, store, gatewayOAuthPreparation(registrar.preparePortalClient))
	return err
}

func gatewayOAuthPreparation(prepare kubeobserve.PreparePortalClient) kubeobserve.PreparePortalClient {
	return func(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
		deadline, bounded := ctx.Deadline()
		if !bounded || ctx.Err() != nil || time.Until(deadline) < gatewayEnrollmentPublishBudget {
			return nil, nil, errGatewayOAuthWindow
		}
		create, finish, err := prepare(ctx, spec)
		// Mint and WhoAmI use the same attempt. Recheck before recording
		// either claim so a fresh credential can be used on the next retry.
		if err == nil && (ctx.Err() != nil || time.Until(deadline) < gatewayEnrollmentPublishBudget) {
			return nil, finish, errGatewayOAuthWindow
		}
		return create, finish, err
	}
}

func pendingGatewayOAuthReceipts(ctx context.Context, delivery kubeobserve.PortalEnrollmentConfig, profiles []gatewayEnrollmentProfile,
	read func(context.Context, kubeobserve.OpenBaoPortalEnrollmentConfig) (string, error),
) ([]gatewayEnrollmentProfile, error) {
	clients := make(map[string]bool, len(profiles))
	var pending []gatewayEnrollmentProfile
	for _, profile := range profiles {
		id, err := read(ctx, gatewayOAuthConfig(delivery, profile))
		if errors.Is(err, kubeobserve.ErrPortalOAuthReceiptPending) {
			pending = append(pending, profile)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("gateway %s OAuth: %w", profile.purpose, err)
		}
		if clients[id] {
			return nil, errors.New("the installed gateway OAuth clients are not distinct")
		}
		clients[id] = true
	}
	return pending, nil
}

func gatewayOAuthDelivery(origin string) (kubeobserve.PortalEnrollmentConfig, error) {
	address, https := strings.CutPrefix(origin, "https://")
	endpoint, err := netip.ParseAddrPort(address)
	if !https || err != nil || endpoint.String() != address || endpoint.Port() == 0 ||
		endpoint.Addr().Zone() != "" || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Is4In6() {
		return kubeobserve.PortalEnrollmentConfig{}, errors.New("invalid Kubernetes API origin for gateway OAuth")
	}
	roots, err := LoadRoots(gatewayEnrollmentKubernetes + "/ca.crt")
	if err != nil {
		return kubeobserve.PortalEnrollmentConfig{}, errors.New("cannot load the gateway OAuth Kubernetes CA")
	}
	token, err := WALGenesisTokenFile(gatewayEnrollmentKubernetes + "/token")
	if err != nil {
		return kubeobserve.PortalEnrollmentConfig{}, err
	}
	return kubeobserve.PortalEnrollmentConfig{
		KubernetesOrigin: origin, RootCAs: roots, Credential: token, RequestTimeout: 5 * time.Second,
		InstallationID: "iori-mvp", Namespace: "prt-iori", ReleaseName: "iori", Issuer: gatewayEnrollmentIssuer,
	}, nil
}

func gatewayOAuthConfig(delivery kubeobserve.PortalEnrollmentConfig, profile gatewayEnrollmentProfile) kubeobserve.OpenBaoPortalEnrollmentConfig {
	purpose := string(profile.purpose)
	delivery.PortalOrigin, delivery.Audience, delivery.ClientName = profile.origin, profile.audience, "iori-cli-"+purpose
	receipt := "iori-api-oauth-" + purpose + "-receipt"
	if profile.purpose == platformsecrets.OAuthBrowser {
		delivery.ClientName, receipt = cliportal.KindBrowserClientName, cliportal.KindBrowserReceiptName
	}
	return kubeobserve.OpenBaoPortalEnrollmentConfig{
		PortalEnrollmentConfig: delivery, ReceiptName: receipt,
		Purpose: profile.purpose, Mode: platformsecrets.ModeBootstrap,
	}
}

func gatewayEnrollmentTLSPeer(name string) KanameScopedPeer {
	return KanameScopedPeer{
		Address: gatewayEnrollmentPeer,
		PeerURI: gatewayEnrollmentPeerURI,
		TLS: MTLS{
			CertificateFile: gatewayEnrollmentDir + "/" + name + ".crt",
			KeyFile:         gatewayEnrollmentDir + "/" + name + ".key",
			CAFile:          gatewayEnrollmentCA,
		},
	}
}
