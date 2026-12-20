// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// The database enrollment report channel uses the installed controller identity.
const managedControllerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller"

type managedIssuerConfiguration struct {
	Version       int      `json:"version"`
	Timeout       Duration `json:"timeout"`
	AssignmentAPI MTLS     `json:"assignmentApi"`
	Kubernetes    struct {
		Origin    string `json:"origin"`
		CAFile    string `json:"caFile"`
		TokenFile string `json:"tokenFile"`
	} `json:"kubernetes"`
	StateDirectory       string               `json:"stateDirectory,omitempty"`
	StateVolume          string               `json:"stateVolume,omitempty"`
	VaultReaderTokenFile string               `json:"vaultReaderTokenFile"`
	VaultWriterTokenFile string               `json:"vaultWriterTokenFile"`
	VaultCAFile          string               `json:"vaultCaFile"`
	SigningRootFile      string               `json:"signingRootFile"`
	Profile              managedIssuerProfile `json:"profile"`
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

func (p managedIssuerProfile) installed() (kubeobserve.ManagedHTTPSProfile, error) {
	m := assignmentManagedHTTPS{
		GatewayClass: p.GatewayClass, CertificateRequester: p.CertificateRequester, ControllerName: p.ControllerName,
		EnvoyNamespace: p.EnvoyNamespace, ClusterDomain: p.ClusterDomain, ExternalDomain: p.ExternalDomain,
		VaultOrigin: p.VaultOrigin, VaultPKIMount: p.VaultPKIMount, VaultAuthMount: p.VaultAuthMount,
	}
	return m.platformProfile(p.InstallationID, p.ClusterID, true)
}

func loadManagedHTTPSIssuer(path string) (managedIssuerConfiguration, kubeobserve.ManagedHTTPSProfile, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return managedIssuerConfiguration{}, kubeobserve.ManagedHTTPSProfile{}, errors.New("could not open managed HTTPS issuer profile")
	}
	defer clear(raw)
	return parseManagedHTTPSIssuer(raw)
}

func parseManagedHTTPSIssuer(raw []byte) (managedIssuerConfiguration, kubeobserve.ManagedHTTPSProfile, error) {
	var cfg managedIssuerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "managed HTTPS issuer"); err != nil {
		return managedIssuerConfiguration{}, kubeobserve.ManagedHTTPSProfile{}, err
	}
	profile, err := cfg.Profile.installed()
	timeout := cfg.Timeout.Value()
	statePathValid := (cfg.StateVolume == "" && validMaterialPath(cfg.StateDirectory)) ||
		(cfg.StateDirectory == "" && validMaterialPath(cfg.StateVolume))
	if err != nil || cfg.Version != 4 || timeout <= 0 || timeout > issuercontrol.MaxAssignmentAttempt ||
		!statePathValid ||
		profile.CertificateRequester.Namespace != "prt-cert-manager" || profile.CertificateRequester.Name != "cert-manager" ||
		profile.VaultOrigin != "https://openbao.prt-openbao.svc.cluster.local:8200" ||
		profile.GatewayClass.Name != "envoy" || profile.ControllerName != "gateway.envoyproxy.io/prt-envoy" ||
		profile.EnvoyNamespace != "prt-envoy" || profile.ClusterDomain != "cluster.local" ||
		!validMaterialPath(cfg.AssignmentAPI.CAFile) || !validMaterialPath(cfg.AssignmentAPI.CertificateFile) ||
		!validMaterialPath(cfg.AssignmentAPI.KeyFile) || !validMaterialPath(cfg.Kubernetes.TokenFile) ||
		!validMaterialPath(cfg.VaultReaderTokenFile) || !validMaterialPath(cfg.VaultWriterTokenFile) ||
		cfg.VaultReaderTokenFile == cfg.VaultWriterTokenFile || cfg.VaultReaderTokenFile == cfg.Kubernetes.TokenFile ||
		cfg.VaultWriterTokenFile == cfg.Kubernetes.TokenFile ||
		cfg.Kubernetes.Origin == profile.VaultOrigin || cfg.Kubernetes.Origin == issuercontrol.AssignmentAPIOrigin {
		return managedIssuerConfiguration{}, kubeobserve.ManagedHTTPSProfile{}, errors.New("invalid managed HTTPS issuer installation")
	}
	return cfg, profile, nil
}

// RunManagedHTTPSIssuer uses only the central Iori assignment API for its
// desired state and authorization. It authenticates to OpenBao directly with
// the projected Kubernetes credentials of the controller ServiceAccount.
func RunManagedHTTPSIssuer(ctx context.Context, path string) error {
	cfg, profile, err := loadManagedHTTPSIssuer(path)
	if err != nil {
		return err
	}
	api, err := managedHTTPSAssignmentClient(cfg.AssignmentAPI, profile)
	if err != nil {
		return err
	}
	return runManagedHTTPSIssuer(ctx, cfg, profile, api)
}

func managedHTTPSAssignmentClient(material MTLS, profile kubeobserve.ManagedHTTPSProfile) (*issuercontrol.AssignmentClient, error) {
	apiRoots, err := LoadRoots(material.CAFile)
	if err != nil {
		return nil, err
	}
	return issuercontrol.NewAssignmentClient(profile.InstallationID, profile.ClusterID, apiRoots, func() (tls.Certificate, error) {
		return loadAdmissionKeyPair(material.CertificateFile, material.KeyFile)
	})
}

func runManagedHTTPSIssuer(ctx context.Context, cfg managedIssuerConfiguration, profile kubeobserve.ManagedHTTPSProfile, api issuercontrol.AssignmentAPI) error {
	kubeRoots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return err
	}
	provider := effectTokenFile(cfg.Kubernetes.TokenFile, true)
	jwt, err := provider(ctx)
	actor, parseErr := kubeobserve.ManagedHTTPSProjectedWriter(jwt)
	if err != nil || parseErr != nil || actor.Namespace != "prt-openbao" || actor.ServiceAccount != kindidentity.ManagedHTTPSIssuerOwnerRole {
		return errors.New("managed HTTPS issuer needs its own projected Pod credential")
	}
	reader := kubeobserve.RouteReferenceReaderConfig{
		Origin: cfg.Kubernetes.Origin, RootCAs: kubeRoots, Credentials: provider, Timeout: min(cfg.Timeout.Value(), 3*time.Second),
	}
	vaultCA, err := readMaterial(cfg.VaultCAFile, maxCertificateSize, false)
	if err != nil {
		return errors.New("managed HTTPS issuer requires the OpenBao listener CA")
	}
	root, err := readMaterial(cfg.SigningRootFile, maxCertificateSize, false)
	if err != nil {
		return errors.New("managed HTTPS issuer requires the platform signing root")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return errors.New("invalid signing root")
	}
	verifier, err := kubeobserve.NewManagedHTTPSObserver(reader, pool)
	if err != nil {
		return err
	}
	defer verifier.Close()
	journal, err := kindidentity.OpenManagedHTTPSIssuerJournal(cfg.StateDirectory, cfg.StateVolume, true)
	if err != nil {
		return err
	}
	defer journal.Close()
	owner, err := kindidentity.NewManagedHTTPSIssuerOwner(kindidentity.ManagedHTTPSIssuerOwnerConfig{
		Kubernetes: reader, ClusterID: profile.ClusterID, VaultOrigin: profile.VaultOrigin, Journal: journal,
		VaultReaderTokenFile: cfg.VaultReaderTokenFile, VaultWriterTokenFile: cfg.VaultWriterTokenFile, VaultCA: vaultCA, SigningRoot: root,
	})
	if err != nil {
		return err
	}
	defer owner.Close()
	platform := newManagedIssuerPlatform(profile, journal, verifier.ReadManagedHTTPSIssuerClass, owner.VerifyEnrollmentAuthority)
	reconciler, err := issuercontrol.NewReconciler(issuercontrol.ReconcilerConfig{
		InstallationID: profile.InstallationID, ClusterID: profile.ClusterID, Timeout: cfg.Timeout.Value(),
		API: api, Effects: owner, ResolveProfile: platform.resolve, ConfirmProfile: platform.confirm,
		VerifyWorkload: verifier.VerifyCreateWorkload,
	})
	if err != nil {
		return err
	}
	release, err := owner.LockReconciler()
	if err != nil {
		return err
	}
	defer release()
	return reconciler.Run(ctx)
}

// ManagedHTTPSIssuerReady reports whether the locally configured reconciler
// owns the journal. It works while the earlier OpenBao release is waiting
// for Iori to be installed.
func ManagedHTTPSIssuerReady(path string) error {
	cfg, _, err := loadManagedHTTPSIssuer(path)
	if err != nil {
		return err
	}
	journal, err := kindidentity.OpenManagedHTTPSIssuerJournal(cfg.StateDirectory, cfg.StateVolume, false)
	if err != nil {
		return err
	}
	defer journal.Close()
	return kindidentity.ManagedHTTPSIssuerReconcilerReady(journal)
}
