// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const controllerIntrospectionPath = "/internal/tokens/introspect"

type controllerEnrollmentConfig struct {
	Version             int                            `json:"version"`
	InstallationID      string                         `json:"installationId"`
	ServiceAccountID    string                         `json:"serviceAccountId"`
	AccountID           string                         `json:"accountId"`
	ServiceAccountName  string                         `json:"serviceAccountName"`
	KeyName             string                         `json:"keyName"`
	Audience            string                         `json:"audience"`
	PublicAudience      string                         `json:"publicAudience"`
	ControllerPeerURI   string                         `json:"controllerPeerUri"`
	DelegatedSubject    string                         `json:"delegatedSubject"`
	DelegatedBearerFile string                         `json:"delegatedBearerFile"`
	KeyTTL              Duration                       `json:"keyTtl"`
	MaxTokenTTL         Duration                       `json:"maxTokenTtl"`
	TokenKeys           []ioricred.KeyConfig           `json:"tokenKeys"`
	Management          controllerHTTPSPeer            `json:"management"`
	Issuance            controllerHTTPSPeer            `json:"issuance"`
	Introspection       controllerEnrollmentAdmission  `json:"introspection"`
	Kubernetes          controllerEnrollmentKubernetes `json:"kubernetes"`
}

type controllerHTTPSPeer struct {
	Origin     string `json:"origin"`
	CAFile     string `json:"caFile"`
	SPKISHA256 string `json:"spkiSha256"`
}

type controllerEnrollmentAdmission struct {
	URL              string   `json:"url"`
	IAMAddress       string   `json:"iamAddress"`
	ClientURI        string   `json:"clientUri"`
	ServerSPKISHA256 string   `json:"serverSpkiSha256"`
	Timeout          Duration `json:"timeout"`
	TLS              MTLS     `json:"tls"`
}

type controllerEnrollmentKubernetes struct {
	Origin    string `json:"origin"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
	Namespace string `json:"namespace"`
	Secret    string `json:"secret"`
	SecretUID string `json:"secretUid"`
}

// EnrollControllerCredential installs one renewable Kaname credential for the
// controller. A verified ready Secret is the terminal receipt for a replay.
func EnrollControllerCredential(ctx context.Context, path string) error {
	return enrollControllerCredential(ctx, path, "")
}

// EnrollProjectedControllerCredential additionally waits for the kubelet's
// optional Secret projection to match the committed publication.
func EnrollProjectedControllerCredential(ctx context.Context, path, projection string) error {
	if !validMaterialPath(projection) {
		return errors.New("controller enrollment requires a protected credential projection directory")
	}
	return enrollControllerCredential(ctx, path, projection)
}

func enrollControllerCredential(ctx context.Context, path, projection string) error {
	if ctx == nil {
		return errors.New("controller enrollment requires an active context")
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return errors.New("could not read trusted controller enrollment configuration")
	}
	defer clear(raw)
	var cfg controllerEnrollmentConfig
	if err := decodeStrictJSON(raw, &cfg, "controller enrollment configuration"); err != nil {
		return err
	}
	if cfg.Version != 1 || !exactHTTPSOrigin(cfg.Management.Origin) || !exactHTTPSOrigin(cfg.Issuance.Origin) ||
		cfg.Management.Origin == cfg.Issuance.Origin || cfg.Audience == "" || cfg.PublicAudience == "" || cfg.Audience == cfg.PublicAudience ||
		!ownerhttp.ValidPeerURI(cfg.ControllerPeerURI) {
		return errors.New("controller enrollment requires version 1, exact authority origins and a distinct private audience")
	}
	intent := kanameauthority.ControllerEnrollmentIntent{InstallationID: cfg.InstallationID, ServiceAccountID: cfg.ServiceAccountID,
		AccountID: cfg.AccountID, Issuer: cfg.Issuance.Origin, Audience: cfg.Audience, PeerURI: cfg.ControllerPeerURI, KeyName: cfg.KeyName}
	fence, err := cfg.Kubernetes.open(intent)
	if err != nil {
		return err
	}
	defer fence.Close()
	receipt, ready, err := fence.ReadReady(ctx)
	if err != nil {
		return err
	}
	if ready {
		return waitControllerCredentialProjection(ctx, projection, receipt)
	}
	if !validMaterialPath(cfg.DelegatedBearerFile) || slices.Contains([]string{
		cfg.Kubernetes.TokenFile, cfg.Introspection.TLS.KeyFile, cfg.Introspection.TLS.CertificateFile,
	}, cfg.DelegatedBearerFile) {
		return errors.New("controller enrollment requires a separate delegated Kaname bearer file")
	}
	management, err := cfg.Management.load()
	if err != nil {
		return err
	}
	issuance, err := cfg.Issuance.load()
	if err != nil {
		return err
	}
	admission, err := cfg.Introspection.open(intent, cfg.PublicAudience)
	if err != nil {
		return err
	}
	err = kanameauthority.EnrollControllerCredential(ctx, kanameauthority.ControllerEnrollmentConfig{
		InstallationID: cfg.InstallationID, ServiceAccountID: cfg.ServiceAccountID, AccountID: cfg.AccountID, ServiceAccountName: cfg.ServiceAccountName,
		KeyName: cfg.KeyName, Audience: cfg.Audience, PublicAudience: cfg.PublicAudience, ControllerPeerURI: cfg.ControllerPeerURI,
		DelegatedSubject: cfg.DelegatedSubject, Management: management, Issuance: issuance,
		KeyTTL: cfg.KeyTTL.Value(), MaxTokenTTL: cfg.MaxTokenTTL.Value(), TokenKeys: cfg.TokenKeys,
		ReadTokenKey: func(path string, limit int) ([]byte, error) { return readMaterial(path, limit, false) },
		DelegatedBearer: func(ctx context.Context, _ kanameauthority.ControllerEnrollmentIntent) ([]byte, error) {
			return readControllerEnrollmentBearer(ctx, cfg.DelegatedBearerFile)
		},
		LiveIdentity: admission.authenticate,
	}, fence)
	if errors.Is(err, kanameauthority.ErrControllerEnrollmentClaim) {
		// A concurrent installer may have finished since our first read.
		// This resolves only a complete receipt on the pinned Secret.
		if receipt, ready, readErr := fence.ReadReady(ctx); ready && readErr == nil {
			return waitControllerCredentialProjection(ctx, projection, receipt)
		}
	}
	if err != nil || projection == "" {
		return err
	}
	receipt, ready, err = fence.ReadReady(ctx)
	if err != nil || !ready {
		return errors.New("could not confirm the published controller credential")
	}
	return waitControllerCredentialProjection(ctx, projection, receipt)
}

func waitControllerCredentialProjection(ctx context.Context, projection string, receipt kubeobserve.ControllerEnrollmentReceipt) error {
	if projection == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if controllerCredentialProjected(projection, receipt) {
			return ctx.Err()
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
		}
	}
	return errors.New("committed controller credential did not reach its protected projection")
}

func controllerCredentialProjected(projection string, expected kubeobserve.ControllerEnrollmentReceipt) bool {
	profile, err := readMaterial(filepath.Join(projection, kubeobserve.ControllerCredentialProfileKey), 4096, false)
	if err != nil {
		return false
	}
	defer clear(profile)
	receipt, err := kubeobserve.DecodeControllerEnrollmentReceipt(profile)
	if err != nil || receipt != expected || !receipt.KeyExpiresAt.After(time.Now()) {
		return false
	}
	key, err := readMaterial(filepath.Join(projection, kubeobserve.ControllerCredentialPKCS8Key), 4096, true)
	if err != nil {
		return false
	}
	defer clear(key)
	block, rest := pem.Decode(key)
	if block == nil {
		return false
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	privateKey, valid := parsed.(*ecdsa.PrivateKey)
	if err != nil || !valid || privateKey.Curve != elliptic.P256() {
		return false
	}
	public, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	digest := sha256.Sum256(public)
	return err == nil && hex.EncodeToString(digest[:]) == expected.SPKISHA256
}

func (c controllerEnrollmentKubernetes) open(intent kanameauthority.ControllerEnrollmentIntent) (*kubeobserve.ControllerEnrollmentSecretFence, error) {
	roots, err := LoadRoots(c.CAFile)
	if err != nil {
		return nil, errors.New("cannot load controller enrollment Kubernetes CA")
	}
	token, err := WALGenesisTokenFile(c.TokenFile)
	if err != nil {
		return nil, err
	}
	return kubeobserve.NewControllerEnrollmentSecretFence(kubeobserve.ControllerEnrollmentSecretConfig{
		KubernetesOrigin: c.Origin, RootCAs: roots, Credential: token, RequestTimeout: 5 * time.Second,
		Namespace: c.Namespace, SecretName: c.Secret, SecretUID: c.SecretUID, Intent: intent,
	})
}

func (c controllerHTTPSPeer) load() (kanameauthority.ControllerEnrollmentHTTPSPeer, error) {
	if !exactHTTPSOrigin(c.Origin) {
		return kanameauthority.ControllerEnrollmentHTTPSPeer{}, errors.New("Kaname controller peer requires an exact HTTPS origin")
	}
	roots, err := LoadRoots(c.CAFile)
	if err != nil {
		return kanameauthority.ControllerEnrollmentHTTPSPeer{}, errors.New("cannot load controller enrollment Kaname server CA")
	}
	pin, err := ownerFingerprint(c.SPKISHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return kanameauthority.ControllerEnrollmentHTTPSPeer{}, errors.New("controller enrollment requires a Kaname server SPKI fingerprint")
	}
	return kanameauthority.ControllerEnrollmentHTTPSPeer{Origin: c.Origin, RootCAs: roots, LeafSPKI: pin}, nil
}

type installedControllerEnrollmentAdmission struct {
	intent kanameauthority.ControllerEnrollmentIntent
	config access.KanameConfig
}

func (c controllerEnrollmentAdmission) open(intent kanameauthority.ControllerEnrollmentIntent, publicAudience string) (installedControllerEnrollmentAdmission, error) {
	origin, introspectionPath := strings.CutSuffix(c.URL, controllerIntrospectionPath)
	if !introspectionPath || !exactHTTPSOrigin(origin) || c.Timeout.Value() <= 0 || c.Timeout.Value() > 10*time.Second ||
		!ownerhttp.ValidPeerURI(c.ClientURI) || c.ClientURI == intent.PeerURI {
		return installedControllerEnrollmentAdmission{}, errors.New("controller enrollment requires an exact introspection endpoint and a separate client identity")
	}
	parsed, _ := url.Parse(origin) // validated by exactHTTPSOrigin
	iamHost, iamPort, err := net.SplitHostPort(c.IAMAddress)
	port, portErr := strconv.ParseUint(iamPort, 10, 16)
	if err != nil || iamHost != parsed.Hostname() || portErr != nil || port == 0 {
		return installedControllerEnrollmentAdmission{}, errors.New("controller enrollment requires the colocated Kaname IAM address")
	}
	pin, err := ownerFingerprint(c.ServerSPKISHA256)
	if err != nil || pin == ([sha256.Size]byte{}) {
		return installedControllerEnrollmentAdmission{}, errors.New("controller enrollment requires the Kaname introspection server SPKI fingerprint")
	}
	trust, err := c.TLS.Load()
	if err != nil {
		return installedControllerEnrollmentAdmission{}, errors.New("cannot load controller enrollment introspection TLS")
	}
	client := trust.Certificates[0].Leaf
	if !ownerhttp.MatchesPeerURI(client, c.ClientURI) || !ownerhttp.CertificateChainValidAt([]*x509.Certificate{client}, time.Now()) ||
		!slices.Contains(client.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || sha256.Sum256(client.RawSubjectPublicKeyInfo) == pin {
		return installedControllerEnrollmentAdmission{}, errors.New("controller enrollment introspection client certificate does not match its dedicated identity")
	}
	trust.ServerName = parsed.Hostname()
	trust.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
			return errors.New("controller enrollment introspection peer did not match its pin")
		}
		return nil
	}
	return installedControllerEnrollmentAdmission{intent: intent, config: access.KanameConfig{
		IntrospectionURL: c.URL, IAMAddress: c.IAMAddress, TLSConfig: trust, Timeout: c.Timeout.Value(),
		Issuer: intent.Issuer, Audience: intent.Audience, ExcludedAudience: publicAudience,
	}}, nil
}

func (c installedControllerEnrollmentAdmission) authenticate(ctx context.Context, profile kanameauthority.ControllerCredentialProfile, bearer string) (access.Actor, error) {
	if profile.Issuer != c.intent.Issuer || profile.Audience != c.intent.Audience || profile.AccountID != c.intent.AccountID ||
		profile.ServiceAccountID != c.intent.ServiceAccountID || profile.PeerURI != c.intent.PeerURI || profile.ClientID == "" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	config := c.config
	config.ServiceAccountClients = map[string]string{profile.ClientID: profile.ServiceAccountID}
	authority, err := access.NewDirectKaname(config)
	if err != nil {
		return access.Actor{}, access.ErrUnavailable
	}
	defer authority.Close()
	return authority.Authenticate(ctx, bearer)
}

func readControllerEnrollmentBearer(ctx context.Context, path string) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, errors.New("controller enrollment delegated credential is unavailable")
	}
	raw, err := readMaterial(path, 16<<10, true)
	defer clear(raw)
	if err != nil {
		return nil, errors.New("could not read the trusted controller enrollment delegated credential")
	}
	return bytes.Clone(bytes.TrimSpace(raw)), nil
}
