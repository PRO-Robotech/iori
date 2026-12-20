// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// ManagedHTTPSIssuerOwnerConfig is installed only in the isolated route PKI
// owner. Kubernetes projects role-specific audiences for this ServiceAccount.
// VaultCA authenticates the OpenBao listener for the controller and cert-manager.
// SigningRoot is the public platform root of the namespaced issuing CA.
// The caller keeps Journal open until the owner has stopped.
type ManagedHTTPSIssuerOwnerConfig struct {
	Kubernetes                                 kubeobserve.RouteReferenceReaderConfig
	ClusterID                                  string
	VaultOrigin                                string
	Journal                                    *ManagedHTTPSIssuerJournal
	VaultReaderTokenFile, VaultWriterTokenFile string
	VaultCA, SigningRoot                       []byte
}

type ManagedHTTPSIssuerOwner struct {
	kubernetes             kubernetesAPI
	credential             kubeobserve.CredentialProvider
	reader, writer         *routeIssuerSession
	clusterID, vaultOrigin string
	journal                *ManagedHTTPSIssuerJournal
	vaultCA                []byte
	signingRoot            *x509.Certificate
}

func NewManagedHTTPSIssuerOwner(cfg ManagedHTTPSIssuerOwnerConfig) (*ManagedHTTPSIssuerOwner, error) {
	kubeOrigin, err := ioriclient.NormalizeOrigin(cfg.Kubernetes.Origin)
	vaultOrigin, vaultErr := ioriclient.NormalizeOrigin(cfg.VaultOrigin)
	if err != nil || kubeOrigin != cfg.Kubernetes.Origin || cfg.Kubernetes.RootCAs == nil || cfg.Kubernetes.RootCAs.Equal(x509.NewCertPool()) ||
		!jwsv1.ValidID(cfg.ClusterID) || cfg.Kubernetes.Credentials == nil || cfg.Kubernetes.Timeout <= 0 || cfg.Kubernetes.Timeout > 30*time.Second ||
		vaultErr != nil || vaultOrigin != cfg.VaultOrigin || !routeIssuerAbsolutePath(cfg.VaultReaderTokenFile) ||
		!routeIssuerAbsolutePath(cfg.VaultWriterTokenFile) || cfg.VaultReaderTokenFile == cfg.VaultWriterTokenFile {
		return nil, errors.New("invalid managed HTTPS issuer owner configuration")
	}
	endpoint, err := url.Parse(kubeOrigin)
	if err != nil {
		return nil, errors.New("invalid Kubernetes origin for managed HTTPS issuer")
	}
	now := time.Now()
	root, err := kindRoot(string(cfg.SigningRoot), now)
	if err != nil {
		return nil, err
	}
	vaultRoots, err := openBaoCARoots(cfg.VaultCA, now)
	if err != nil {
		return nil, err
	}
	if cfg.Journal == nil || trustedfile.CheckPrivateDirectory(cfg.Journal.directory) != nil {
		return nil, errRouteIssuerState
	}
	vaultEndpoint, err := url.Parse(vaultOrigin)
	if err != nil || vaultEndpoint.Scheme != "https" || vaultOrigin == kubeOrigin {
		return nil, errors.New("invalid managed HTTPS OpenBao listener")
	}
	bao := baoClient{origin: vaultOrigin, http: newAPIClient(vaultRoots, vaultEndpoint.Hostname())}
	bao.http.Timeout = cfg.Kubernetes.Timeout
	client := newAPIClient(cfg.Kubernetes.RootCAs.Clone(), endpoint.Hostname())
	client.Timeout = cfg.Kubernetes.Timeout
	return &ManagedHTTPSIssuerOwner{
		kubernetes: kubernetesAPI{client: client, origin: *endpoint}, credential: cfg.Kubernetes.Credentials,
		reader:    newRouteIssuerSession(bao, cfg.Kubernetes.Credentials, ManagedHTTPSIssuerReaderRole, cfg.VaultReaderTokenFile),
		writer:    newRouteIssuerSession(bao, cfg.Kubernetes.Credentials, ManagedHTTPSIssuerOwnerRole, cfg.VaultWriterTokenFile),
		clusterID: cfg.ClusterID, vaultOrigin: vaultOrigin, journal: cfg.Journal, vaultCA: bytes.Clone(cfg.VaultCA), signingRoot: root,
	}, nil
}

func routeIssuerAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsRune(path, '\x00')
}

func (o *ManagedHTTPSIssuerOwner) Close() {
	if o != nil {
		o.kubernetes.client.CloseIdleConnections()
		o.reader.forget("")
		o.writer.forget("")
		o.reader.bao.http.CloseIdleConnections()
	}
}

type routeIssuerCheck func(context.Context) error

var (
	managedHTTPSRouteName = regexp.MustCompile(`^iori-web-[a-f0-9]{32}$`)
	managedHTTPSAccount   = regexp.MustCompile(`^acc[0-9a-hjkmnp-tv-z]{17}$`)
)

// Ensure admits the per-route issuer only after the caller independently
// verifies the active workload assignment and the owner confirms both the
// Kubernetes object lifetimes and the OpenBao signing restrictions.
func (o *ManagedHTTPSIssuerOwner) Ensure(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, checkCurrent func(context.Context) error) (uid string, err error) {
	start := time.Now()
	stage := "authorize"
	// Stages are local constants. Never log an Agent URL, role, request
	// contents or raw error from Kubernetes, OpenBao or the controller.
	defer func() {
		if err != nil {
			slog.Warn("managed HTTPS issuer deferred", "stage", stage, "elapsed_ms", time.Since(start).Milliseconds())
		}
	}()
	plan := route.IssuerPlan()
	if !o.validIssuerCall(ctx, plan, checkCurrent) {
		return "", errors.New("invalid authorized managed HTTPS issuer plan")
	}
	if err := checkCurrent(ctx); err != nil {
		return "", err
	}
	stage = "kubernetes_identity"
	kube, err := o.routeIssuerKubernetes(ctx)
	if err != nil {
		return "", err
	}
	if err := kube.verifyRouteIssuerParents(ctx, plan); err != nil {
		return "", err
	}
	stage = "issuer_receipt"
	state, err := o.openRouteIssuerState(plan)
	if err != nil {
		return "", err
	}
	defer state.release()
	objects := routeIssuerObjects(plan, o.vaultCA)
	if err := state.bind(ctx, kube, objects); err != nil {
		return "", err
	}
	stage = "openbao_authority"
	authority, err := o.verifyRouteIssuerAuthority(ctx, plan.HostSuffix)
	if err != nil {
		return "", err
	}
	roles, err := routeIssuerOpenBaoRoles(plan, authority)
	if err != nil {
		return "", err
	}
	for _, object := range objects[:2] {
		stage = "ensure_" + object.kind
		if err := state.ensure(ctx, kube, object, checkCurrent); err != nil {
			return "", err
		}
	}
	// Publish the TokenRequest grant and Issuer after OpenBao confirms both
	// roles. The ServiceAccount and unbound Role grant no signing access.
	stage = "record_authority"
	if err := state.setAuthority(authority); err != nil {
		return "", err
	}
	stage = "openbao_roles"
	for _, role := range roles {
		if err := o.ensureRouteIssuerRole(ctx, role, checkCurrent); err != nil {
			return "", err
		}
	}
	for _, object := range objects[2:] {
		stage = "ensure_" + object.kind
		if err := state.ensure(ctx, kube, object, checkCurrent); err != nil {
			return "", err
		}
	}
	for _, object := range objects {
		stage = "verify_" + object.kind
		if err := state.verify(ctx, kube, object); err != nil {
			return "", err
		}
	}
	stage = "issuer_parents"
	if err := kube.verifyRouteIssuerParents(ctx, plan); err != nil {
		return "", err
	}
	stage = "authorize"
	if err := checkCurrent(ctx); err != nil {
		return "", err
	}
	return state.receipt.Claims["Issuer"].UID, ctx.Err()
}

// VerifyEnrollmentAuthority uses the owner's credentials to check the target's
// exact Kubernetes parents and the OpenBao signing authority before the first
// installation enrollment. It does not create route resources.
func (o *ManagedHTTPSIssuerOwner) VerifyEnrollmentAuthority(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute) error {
	plan := route.IssuerPlan()
	if !o.validIssuerTarget(ctx, plan) {
		return errors.New("invalid managed HTTPS platform enrollment")
	}
	api, err := o.routeIssuerKubernetes(ctx)
	if err != nil {
		return err
	}
	if err := api.verifyRouteIssuerParents(ctx, plan); err != nil {
		return err
	}
	_, err = o.verifyRouteIssuerAuthority(ctx, plan.HostSuffix)
	return err
}

func (o *ManagedHTTPSIssuerOwner) validIssuerCall(ctx context.Context, plan kubeobserve.ManagedHTTPSIssuerPlan, check routeIssuerCheck) bool {
	return check != nil && o.validIssuerTarget(ctx, plan)
}

func (o *ManagedHTTPSIssuerOwner) validIssuerTarget(ctx context.Context, plan kubeobserve.ManagedHTTPSIssuerPlan) bool {
	return o != nil && o.kubernetes.client != nil && ctx != nil && ctx.Err() == nil && managedHTTPSAccount.MatchString(plan.Namespace) &&
		managedHTTPSRouteName.MatchString(plan.ServiceAccount) && plan.VaultOrigin == o.vaultOrigin && plan.Deployment.ClusterID == o.clusterID
}

func (o *ManagedHTTPSIssuerOwner) routeIssuerKubernetes(ctx context.Context) (kubernetesAPI, error) {
	credential, err := o.credential(ctx)
	actor, actorErr := kubeobserve.ManagedHTTPSProjectedWriter(credential)
	if err != nil || actorErr != nil || actor.Namespace != openBaoNamespace || actor.ServiceAccount != ManagedHTTPSIssuerOwnerRole {
		return kubernetesAPI{}, errors.New("managed HTTPS issuer requires the projected Kubernetes owner credential")
	}
	kube := o.kubernetes
	kube.token = credential
	return kube, ctx.Err()
}

var errManagedHTTPSBaoMissing = errors.New("OpenBao managed HTTPS record is missing")

func routeIssuerBaoRequest(ctx context.Context, session *routeIssuerSession, method, path string, input any) (map[string]any, error) {
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return nil, errors.New("encode OpenBao managed HTTPS role")
		}
	}
	token, until, err := session.authorize(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, session.bao.origin+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid OpenBao managed HTTPS request")
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("X-Vault-Namespace", kubeobserve.ManagedHTTPSVaultNamespace)
	response, err := session.bao.http.Do(req)
	if err != nil {
		return nil, errors.Join(errors.New("OpenBao managed HTTPS API unavailable"), ctx.Err())
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		session.forget(token)
	}
	if response.StatusCode == http.StatusNotFound && method == http.MethodGet {
		return nil, errManagedHTTPSBaoMissing
	}
	if method != http.MethodGet && (response.StatusCode == http.StatusOK || response.StatusCode == http.StatusNoContent) {
		return nil, ctx.Err()
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenBao managed HTTPS %s returned HTTP %d", method, response.StatusCode)
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, errors.New("invalid OpenBao managed HTTPS response format")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, baoAuditMaxBodyBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > baoAuditMaxBodyBytes {
		return nil, errors.New("invalid OpenBao managed HTTPS response size")
	}
	reply, err := nativecreate.DecodeObject(raw)
	data, ok := reply["data"].(map[string]any)
	if err != nil || !ok || reply["auth"] != nil || reply["errors"] != nil {
		return nil, errors.New("invalid OpenBao managed HTTPS response")
	}
	return data, ctx.Err()
}
