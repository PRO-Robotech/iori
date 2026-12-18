// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	managedIssuerOrigin  = "https://iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local"
	managedIssuerURI     = "spiffe://iori-kind.local/owners/iori-managed-https-issuer"
	managedControllerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller"
)

type managedIssuerConfiguration struct {
	Version       int                `json:"version"`
	Timeout       Duration           `json:"timeout"`
	ControllerURI string             `json:"controllerUri"`
	Listen        ControllerListener `json:"listen"`
	Kubernetes    struct {
		Origin    string `json:"origin"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
	} `json:"kubernetes"`
	StateDirectory    string               `json:"stateDirectory"`
	VaultReaderSocket string               `json:"vaultReaderSocket"`
	VaultWriterSocket string               `json:"vaultWriterSocket"`
	VaultCAFile       string               `json:"vaultCaFile"`
	SigningRootFile   string               `json:"signingRootFile"`
	Profile           managedIssuerProfile `json:"profile"`
}

type managedIssuerProfile struct {
	InstallationID       string                           `json:"installationId"`
	ClusterID            string                           `json:"clusterId"`
	GatewayClass         kubeobserve.RouteReferenceObject `json:"gatewayClass"`
	CertificateRequester kubeobserve.RouteReferenceObject `json:"certificateRequester"`
	ControllerName       string                           `json:"controllerName"`
	EnvoyNamespace       string                           `json:"envoyNamespace"`
	ClusterDomain        string                           `json:"clusterDomain"`
	ExternalDomain       string                           `json:"externalDomain,omitempty"`
	VaultOrigin          string                           `json:"vaultOrigin"`
	VaultPKIMount        string                           `json:"vaultPkiMount"`
	VaultAuthMount       string                           `json:"vaultAuthMount"`
}

func (p managedIssuerProfile) installed(deferredClass bool) (kubeobserve.ManagedHTTPSProfile, error) {
	m := assignmentManagedHTTPS{
		GatewayClass: p.GatewayClass, CertificateRequester: p.CertificateRequester, ControllerName: p.ControllerName,
		EnvoyNamespace: p.EnvoyNamespace, ClusterDomain: p.ClusterDomain, ExternalDomain: p.ExternalDomain,
		VaultOrigin: p.VaultOrigin, VaultPKIMount: p.VaultPKIMount, VaultAuthMount: p.VaultAuthMount,
	}
	return m.platformProfile(p.InstallationID, p.ClusterID, deferredClass)
}

// OpenManagedHTTPSIssuer opens only the internal control channel. The owner
// keeps its Kubernetes identity and the two Agent sockets out of Iori Pods.
func OpenManagedHTTPSIssuer(ctx context.Context, path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not open managed HTTPS issuer profile")
	}
	defer clear(raw)
	var cfg managedIssuerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "managed HTTPS issuer"); err != nil {
		return nil, nil, err
	}
	deferredClass := cfg.Version == 2
	profile, err := cfg.Profile.installed(deferredClass)
	timeout := cfg.Timeout.Value()
	if err != nil || (cfg.Version != 1 && !deferredClass) || timeout <= 0 || timeout > issuercontrol.MaxTransaction || cfg.ControllerURI != managedControllerURI ||
		profile.CertificateRequester.Namespace != "prt-cert-manager" || profile.CertificateRequester.Name != "cert-manager" ||
		profile.VaultOrigin != "https://openbao.prt-openbao.svc.cluster.local:8200" ||
		(deferredClass && (profile.GatewayClass.Name != "envoy" || profile.ControllerName != "gateway.envoyproxy.io/prt-envoy" ||
			profile.EnvoyNamespace != "prt-envoy" || profile.ClusterDomain != "cluster.local")) ||
		!validMaterialPath(cfg.Kubernetes.TokenFile) || cfg.Kubernetes.Origin == profile.VaultOrigin ||
		cfg.Kubernetes.Origin == managedIssuerOrigin {
		return nil, nil, errors.New("invalid managed HTTPS issuer installation")
	}
	server, err := managedIssuerServer(cfg.Listen, timeout)
	if err != nil {
		return nil, nil, err
	}
	kubeRoots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, err
	}
	provider := effectTokenFile(cfg.Kubernetes.TokenFile, true)
	jwt, err := provider(ctx)
	actor, parseErr := kubeobserve.ManagedHTTPSProjectedWriter(jwt)
	if err != nil || parseErr != nil || actor.Namespace != "prt-openbao" || actor.ServiceAccount != kindidentity.ManagedHTTPSIssuerOwnerRole {
		return nil, nil, errors.New("managed HTTPS issuer needs its own projected Pod credential")
	}
	reader := kubeobserve.RouteReferenceReaderConfig{Origin: cfg.Kubernetes.Origin, RootCAs: kubeRoots, Credentials: provider, Timeout: min(timeout, 3*time.Second)}
	vaultCA, err := readMaterial(cfg.VaultCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, nil, errors.New("managed HTTPS issuer requires the OpenBao listener CA")
	}
	root, err := readMaterial(cfg.SigningRootFile, maxCertificateSize, false)
	if err != nil {
		return nil, nil, errors.New("managed HTTPS issuer requires the platform signing root")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, nil, errors.New("invalid signing root")
	}
	verifier, err := kubeobserve.NewManagedHTTPSObserver(reader, pool)
	if err != nil {
		return nil, nil, err
	}
	owner, err := kindidentity.NewManagedHTTPSIssuerOwner(kindidentity.ManagedHTTPSIssuerOwnerConfig{
		Kubernetes: reader, ClusterID: profile.ClusterID, VaultOrigin: profile.VaultOrigin, StateDirectory: cfg.StateDirectory,
		VaultReaderSocket: cfg.VaultReaderSocket, VaultWriterSocket: cfg.VaultWriterSocket, VaultCA: vaultCA, SigningRoot: root,
	})
	if err != nil {
		_ = verifier.Close()
		return nil, nil, err
	}
	closeOwner := func() { owner.Close(); _ = verifier.Close() }
	handler := issuercontrol.Config{
		Profile: profile, ControllerURI: cfg.ControllerURI, Timeout: timeout, VerifyWorkload: verifier.VerifyCreateWorkload,
	}
	if deferredClass {
		platform := newManagedIssuerPlatform(profile, cfg.StateDirectory, verifier.ReadManagedHTTPSIssuerClass, owner.VerifyEnrollmentAuthority)
		handler.Profile = kubeobserve.ManagedHTTPSProfile{}
		handler.ResolveProfile = platform.resolve
		handler.ConfirmProfile = platform.confirm
	}
	server.Handler, err = issuercontrol.NewHandler(handler, owner)
	if err != nil {
		closeOwner()
		return nil, nil, err
	}
	return server, closeOwner, nil
}

// Reopen the projected controller pair for each transaction. The owner
// shares the backend server issuer with the private API, while its DNS and
// URI identities are distinct and never supplied by an application.
func (cfg assignmentControllerConfig) managedIssuerClient() (*issuercontrol.Client, error) {
	// The stream covers several independent authorization round trips.
	// Individual controller requests retain their shorter timeout.
	authority := ReferenceOwner{Owner: ReadOwner{
		Origin: managedIssuerOrigin, PeerURI: managedIssuerURI, TLS: cfg.Iori.Connection.TLS,
	}, Timeout: Duration(issuercontrol.MaxTransaction)}
	transport, err := authority.load()
	if err != nil || !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, managedControllerURI) {
		return nil, errors.New("managed HTTPS requires the installed controller client identity")
	}
	return issuercontrol.NewClient(transport)
}

func (cfg assignmentControllerConfig) ensureManagedIssuer(ctx context.Context, plan *kubeobserve.ManagedHTTPSRoute,
	check func(context.Context) error,
) (string, error) {
	client, err := cfg.managedIssuerClient()
	if err != nil {
		return "", err
	}
	return client.Ensure(ctx, plan, check)
}

func managedIssuerServer(listen ControllerListener, timeout time.Duration) (*http.Server, error) {
	// Refresh the projected serving pair for each connection. This listener
	// is independent of the Kubernetes admission endpoint.
	if !validListenerAddress(listen.Address) {
		return nil, errors.New("invalid managed HTTPS issuer listener")
	}
	callerRoots, err := LoadRoots(listen.ClientCAFile)
	if err != nil {
		return nil, err
	}
	pair := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, err := loadAdmissionKeyPair(listen.CertificateFile, listen.KeyFile)
		now := time.Now()
		if err != nil || !ownerhttp.MatchesPeerURI(cert.Leaf, managedIssuerURI) ||
			len(cert.Leaf.ExtKeyUsage) != 1 || cert.Leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
			cert.Leaf.VerifyHostname("iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local") != nil ||
			now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
			return nil, errors.New("invalid managed HTTPS owner serving identity")
		}
		return &cert, nil
	}
	if _, err := pair(nil); err != nil {
		return nil, err
	}
	srv := ownerHTTPServer(listen.Address, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: pair,
		ClientCAs: callerRoots, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			// Go runs VerifyConnection after chain verification but before
			// HandshakeComplete. The stream handler rechecks the completed
			// handshake and validity periods on every challenge.
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 ||
				!ownerhttp.MatchesPeerURI(s.PeerCertificates[0], managedControllerURI) {
				return errors.New("managed HTTPS issuer requires the installed controller")
			}
			return nil
		},
	}, timeout)
	srv.ReadTimeout = timeout
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP2(true)
	return srv, nil
}
