// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

// The OpenBao image links /var/run to /run. The material reader only follows
// Kubernetes AtomicWriter links within a trusted mount, never its parents.
const (
	gatewayEnrollmentDir        = "/run/iori/portal-enrollment"
	gatewayEnrollmentKubernetes = "/run/iori/portal-enrollment-kubernetes"
	gatewayEnrollmentIssuer     = "https://kaname.prt-kaname.svc.cluster.local:9096"
	gatewayEnrollmentIdentity   = "https://kaname.prt-kaname.svc.cluster.local:9098/iam/v1/me"
	gatewayEnrollmentPeer       = "kaname-internal.prt-kaname.svc.cluster.local:9091"
	gatewayEnrollmentPeerURI    = "spiffe://kaname.local/ns/prt-kaname/sa/kaname"
	gatewayEnrollmentCA         = gatewayEnrollmentDir + "/kaname-ca.pem"
	gatewayBootstrapTimeout     = 5 * time.Minute
	gatewayAgentStopTimeout     = 3 * time.Second
	gatewaySocketProbeTimeout   = time.Second
)

var errGatewayAgentStopped = errors.New("gateway OAuth enrollment Agent stopped unexpectedly")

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

type gatewayEnrollmentTarget struct {
	purpose platformsecrets.OAuthEnrollmentPurpose
	path    string
}

// BootstrapGatewayClients runs the gateway init container's OAuth enrollment.
// Each purpose uses the existing v2 enrollment and its sealed receipt.
func BootstrapGatewayClients(ctx context.Context) (result error) {
	ctx, cancel := context.WithTimeout(ctx, gatewayBootstrapTimeout)
	defer cancel()
	targets, err := gatewayEnrollmentTargets(gatewayEnrollmentDir)
	if err != nil {
		return err
	}
	socketDir := filepath.Dir(platformsecrets.OAuthEnrollmentAgentSocket)
	if err := clearGatewayAgentSocket(ctx, socketDir); err != nil {
		return err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), gatewaySocketProbeTimeout)
		defer stop()
		result = errors.Join(result, clearGatewayAgentSocket(cleanup, socketDir))
	}()
	return runGatewayEnrollment(ctx, targets, gatewayAgentCommand, EnrollPortalClient)
}

func gatewayEnrollmentTargets(dir string) ([]gatewayEnrollmentTarget, error) {
	targets := make([]gatewayEnrollmentTarget, 0, len(gatewayEnrollmentProfiles))
	var apiOrigin string
	for _, profile := range gatewayEnrollmentProfiles {
		path := filepath.Join(dir, string(profile.purpose)+".json")
		cfg, err := readGatewayEnrollment(path)
		if err != nil {
			return nil, fmt.Errorf("gateway OAuth enrollment configuration for %s: %w", profile.purpose, err)
		}
		if !validGatewayEnrollment(cfg, profile) {
			return nil, fmt.Errorf("invalid gateway OAuth enrollment binding for %s", profile.purpose)
		}
		if apiOrigin != "" && cfg.Kubernetes.Origin != apiOrigin {
			return nil, errors.New("gateway OAuth enrollment profiles must share one Kubernetes API origin")
		}
		apiOrigin = cfg.Kubernetes.Origin
		targets = append(targets, gatewayEnrollmentTarget{purpose: profile.purpose, path: path})
	}
	return targets, nil
}

func readGatewayEnrollment(path string) (portalEnrollmentConfig, error) {
	var cfg portalEnrollmentConfig
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("missing or unsafe projection")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "gateway OAuth enrollment configuration"); err != nil {
		return cfg, errors.New("invalid JSON configuration")
	}
	return cfg, nil
}

func validGatewayEnrollment(cfg portalEnrollmentConfig, profile gatewayEnrollmentProfile) bool {
	if cfg.Version != 2 || cfg.OpenBao == nil || cfg.ProjectedIDFile != "" ||
		cfg.OpenBao.Purpose != profile.purpose || cfg.OpenBao.AgentSocket != platformsecrets.OAuthEnrollmentAgentSocket ||
		(cfg.OpenBao.Mode != "install" && cfg.OpenBao.Mode != "verify") {
		return false
	}
	purpose := string(profile.purpose)
	if cfg.InstallationID != "iori-mvp" || cfg.ClientName != "iori-cli-"+purpose ||
		cfg.PortalOrigin != profile.origin || cfg.Audience != profile.audience || cfg.SelectAudience != profile.selectAudience ||
		cfg.Issuer != gatewayEnrollmentIssuer || cfg.BootstrapAudience != gatewayEnrollmentIssuer ||
		cfg.IdentityURL != gatewayEnrollmentIdentity || cfg.IdentityCAFile != gatewayEnrollmentCA {
		return false
	}
	kube := cfg.Kubernetes
	address, https := strings.CutPrefix(kube.Origin, "https://")
	endpoint, err := netip.ParseAddrPort(address)
	if !https || err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" ||
		kube.Namespace != "prt-iori" || kube.Release != "iori" || kube.Secret != "" ||
		kube.Receipt != "iori-api-oauth-"+purpose+"-receipt" ||
		kube.CAFile != gatewayEnrollmentKubernetes+"/ca.crt" || kube.TokenFile != gatewayEnrollmentKubernetes+"/token" {
		return false
	}
	return cfg.Mint == gatewayEnrollmentTLSPeer("mint") && cfg.Edge == gatewayEnrollmentTLSPeer("edge")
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

func gatewayAgentCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/bao", "agent", "-config=/etc/iori/bao-agent/agent.hcl")
	cmd.Dir = "/"
	// OpenBao resolves its CLI configuration before Kubernetes auto-auth. With
	// no HOME it tries to run a shell through PATH. Give it only the read-only
	// projection of agent.hcl and ca.crt. No ambient environment or token file
	// from the parent process is inherited and the standard streams stay nil.
	cmd.Env = []string{"HOME=/etc/iori/bao-agent"}
	return cmd
}

func runGatewayEnrollment(ctx context.Context, targets []gatewayEnrollmentTarget, command func(context.Context) *exec.Cmd,
	enroll func(context.Context, string, string) error,
) error {
	if err := gatewayEnrollmentCancellation(ctx); err != nil {
		return err
	}
	agentContext, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	cmd := command(agentContext)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = gatewayAgentStopTimeout
	if err := cmd.Start(); err != nil {
		return errors.New("could not start gateway OAuth enrollment Agent")
	}
	enrollmentContext, stopEnrollment := context.WithCancelCause(ctx)
	defer stopEnrollment(nil)
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		stopEnrollment(errGatewayAgentStopped)
		close(done)
	}()
	defer func() {
		stopAgent()
		<-done
	}()
	for _, target := range targets {
		if err := gatewayEnrollmentCancellation(enrollmentContext); err != nil {
			return err
		}
		if err := enroll(enrollmentContext, target.path, ""); err != nil {
			return gatewayEnrollmentFailure(enrollmentContext, target.purpose, err)
		}
	}
	return gatewayEnrollmentCancellation(enrollmentContext)
}

func gatewayEnrollmentFailure(ctx context.Context, purpose platformsecrets.OAuthEnrollmentPurpose, err error) error {
	phase := kubeobserve.PortalEnrollmentPhaseOf(err)
	canceled := gatewayEnrollmentCancellation(ctx)
	// A deadline or stopped Agent can coincide with a Create that reached
	// Kaname. Retain the phase so the operator can reconcile the attempt.
	if phase != kubeobserve.PortalEnrollmentUnclassified && purpose.Valid() {
		var diagnostic error = phase
		var access portalOpenBaoAccessFailure
		if phase == kubeobserve.PortalEnrollmentOpenBaoAccess && errors.As(err, &access) {
			diagnostic = access
		}
		failure := fmt.Errorf("gateway OAuth enrollment failed for %s: %w", purpose, diagnostic)
		if canceled != nil {
			return errors.Join(failure, canceled)
		}
		return failure
	}
	if canceled != nil {
		return canceled
	}
	if !purpose.Valid() {
		return errors.New("gateway OAuth enrollment failed")
	}
	return fmt.Errorf("gateway OAuth enrollment failed for %s", purpose)
}

func gatewayEnrollmentCancellation(ctx context.Context) error {
	if ctx.Err() == nil {
		return nil
	}
	if errors.Is(context.Cause(ctx), errGatewayAgentStopped) {
		return errGatewayAgentStopped
	}
	// A parent context may carry a private cause. Return its standard
	// cancellation category without that cause.
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return context.Canceled
}

// Only the Agent's fixed socket name is eligible for deletion. A reachable
// listener, a symlink and any other existing file cause startup to fail.
func clearGatewayAgentSocket(ctx context.Context, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("could not open the gateway OAuth Agent socket directory")
	}
	defer root.Close()
	name := filepath.Base(platformsecrets.OAuthEnrollmentAgentSocket)
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode().Type() != os.ModeSocket {
		return errors.New("unsafe path at the gateway OAuth Agent socket")
	}
	dialer := net.Dialer{Timeout: gatewaySocketProbeTimeout}
	conn, err := dialer.DialContext(ctx, "unix", filepath.Join(dir, name))
	if err == nil {
		_ = conn.Close()
		return errors.New("gateway OAuth Agent socket is already active")
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("could not verify that the gateway OAuth Agent socket is inactive")
	}
	current, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || current.Mode().Type() != os.ModeSocket || !os.SameFile(info, current) {
		return errors.New("gateway OAuth Agent socket changed during cleanup")
	}
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("could not remove the inactive gateway OAuth Agent socket")
	}
	return nil
}
