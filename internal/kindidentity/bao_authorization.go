// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const (
	authorityDir        = "/var/run/iori/bao-authority/"
	vaultPortalClient   = "iori-cli-vault"
	vaultPortalCallback = "https://iori-vault-portal.prt-iori.svc.cluster.local/cli/v1/oauth/callback"
)

// AuthorizeOpenBaoApps completes the one deferred role after enrollment. The
// Agent owns all OpenBao credentials. The controller reads only public records.
func AuthorizeOpenBaoApps(ctx context.Context, origin string) error {
	api, err := openPlatformAPIOrigin(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	receipt, err := api.waitForVaultEnrollment(ctx)
	if err != nil {
		return err
	}
	pins, err := api.readPublicTrust(ctx, projectionPublicMap)
	if err != nil || !pins.Immutable || !validProjectionPins(pins.Data) {
		return errors.New("missing or invalid immutable projection public keys")
	}
	cas := make(map[string]string)
	for _, name := range []string{"openbao", "kaname-server", "projection-client"} {
		file := name + ".ca.crt"
		if name == "openbao" {
			file = "openbao-ca.crt"
		}
		raw, err := readProjected(authorityDir + file)
		if err != nil {
			return fmt.Errorf("missing public %s trust", name)
		}
		cas[name] = string(raw)
	}
	clientID := receipt.Data["client-id"]
	serverSPKI, err := checkPlatformServers(ctx, cas["openbao"], cas["kaname-server"], clientID)
	if err != nil {
		return err
	}
	agent := newAuditAgentClient(baoAuditSocket)
	defer agent.CloseIdleConnections()
	read := func(ctx context.Context, path string) (map[string]any, error) {
		return readBaoAudit(ctx, agent, path)
	}
	write := func(ctx context.Context, path string, body map[string]any) error {
		return createHumanRole(ctx, agent, path, body)
	}
	_, profile, _, _, err := platformLoginDigests(cas["kaname-server"])
	if err != nil {
		return err
	}
	if err := activatePlatformLogin(ctx, authorizationAgentReader(read), write, cas["kaname-server"], clientID); err != nil {
		return err
	}
	raw, err := verifiedProjectionProfile(ctx, read, cas["projection-client"], profile, serverSPKI, clientID, pins.Data)
	if err != nil {
		return err
	}
	for _, input := range []publishedConfigMap{receipt, pins} {
		current, err := api.readPublicTrust(ctx, input.Metadata.Name)
		if err != nil || !current.Immutable || current.Metadata.UID != input.Metadata.UID || current.Metadata.ResourceVersion != input.Metadata.ResourceVersion {
			return errors.New("public authorization inputs changed during activation")
		}
	}
	return api.publishPublicTrust(ctx, projectionProfileMap, map[string]string{"profile.json": string(raw)})
}

// A native sidecar can have a listening socket before its first Kubernetes
// login. Only the initial read of the existing JWT config may wait for a token.
// The caller verifies that very response before it can create the human role.
func authorizationAgentReader(read func(context.Context, string) (map[string]any, error)) func(context.Context, string) (map[string]any, error) {
	first := true
	return func(ctx context.Context, path string) (map[string]any, error) {
		probe := first && path == platformHumanConfigPath
		first = false
		if !probe {
			return read(ctx, path)
		}
		startup, cancel := context.WithTimeout(ctx, platformAgentStartup)
		defer cancel()
		tick := time.NewTicker(platformAgentProbePeriod)
		defer tick.Stop()
		var last error
		for {
			if err := startup.Err(); err != nil {
				return nil, errors.Join(err, last)
			}
			data, err := read(startup, path)
			if startup.Err() != nil {
				return nil, errors.Join(startup.Err(), err)
			}
			if !errors.Is(err, errBaoAuditForbidden) && !errors.Is(err, errBaoAuditUnavailable) {
				return data, err
			}
			last = err
			select {
			case <-startup.Done():
				return nil, errors.Join(startup.Err(), last)
			case <-tick.C:
			}
		}
	}
}

func (api *kubernetesAPI) waitForVaultEnrollment(ctx context.Context) (publishedConfigMap, error) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		cm, err := api.readPublicTrust(ctx, vaultReceiptMap)
		if err != nil && !errors.Is(err, errKubernetesNotFound) {
			return publishedConfigMap{}, err
		}
		if err == nil && cm.Immutable {
			if !validVaultEnrollment(cm) {
				return publishedConfigMap{}, errors.New("invalid immutable Kaname vault enrollment")
			}
			return cm, nil
		}
		select {
		case <-ctx.Done():
			return publishedConfigMap{}, fmt.Errorf("waiting for Kaname vault enrollment: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func validVaultEnrollment(cm publishedConfigMap) bool {
	m := cm.Metadata
	const prefix = "iori.pro-robotech.io/"
	claim := platformsecrets.OAuthEnrollmentClaim{Attempt: cm.Data["attempt"], Binding: cm.Data["binding"]}
	return cm.Immutable && m.Name == vaultReceiptMap && m.Namespace == "prt-iori" && m.UID != "" &&
		m.Labels[prefix+"installation-id"] == platformInstallationID &&
		m.Annotations["helm.sh/resource-policy"] == "keep" &&
		m.Annotations[prefix+"portal-client-name"] == vaultPortalClient &&
		m.Annotations[prefix+"kaname-issuer"] == platformLoginIssuer &&
		m.Annotations[prefix+"kaname-audience"] == platformLoginOrigin &&
		m.Annotations[prefix+"portal-oauth-callback"] == vaultPortalCallback &&
		m.Annotations[prefix+"portal-enrollment-purpose"] == string(platformsecrets.OAuthVault) &&
		len(cm.Data) == 4 && claim.Valid() && kanameauthority.ValidInteractiveClientID(cm.Data["resource-id"]) &&
		kanameauthority.ValidInteractiveOAuthClientID(cm.Data["client-id"]) &&
		claim.Binding == platformsecrets.OAuthEnrollmentBinding(platformInstallationID, "prt-iori", "iori", vaultReceiptMap, m.UID,
			platformsecrets.OAuthVault, vaultPortalClient, platformLoginIssuer, platformLoginOrigin, vaultPortalCallback)
}

func createHumanRole(ctx context.Context, agent *http.Client, path string, body map[string]any) error {
	if path != platformHumanRolePath {
		return errors.New("invalid deferred JWT role")
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return errors.New("cannot encode the deferred JWT role")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/"+platformHumanRolePath, bytes.NewReader(payload))
	if err != nil {
		return errors.New("invalid deferred JWT role request")
	}
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("Content-Type", "application/json")
	response, err := agent.Do(request)
	if err != nil {
		return errors.New("deferred JWT role Agent request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("deferred JWT role returned HTTP %d", response.StatusCode)
	}
	return nil
}

func checkPlatformServers(ctx context.Context, baoCA, kanameCA, clientID string) (string, error) {
	var serverSPKI string
	for _, service := range []struct{ endpoint, ca string }{
		{platformLoginOrigin + "/v1/sys/health", baoCA},
		{platformLoginJWKS, kanameCA},
	} {
		roots, err := openBaoCARoots([]byte(service.ca), time.Now())
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, service.endpoint, nil)
		if err != nil {
			return "", errors.New("invalid authority endpoint")
		}
		client := newAPIClient(roots, req.URL.Hostname())
		defer client.CloseIdleConnections()
		if service.endpoint == platformLoginJWKS {
			req.Header.Set("Accept", "application/jwk-set+json, application/json")
		}
		response, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("verified TLS request to %s failed", req.URL.Hostname())
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
			return "", fmt.Errorf("unavailable platform endpoint %s HTTP %d", req.URL.Hostname(), response.StatusCode)
		}
		if service.endpoint != platformLoginJWKS {
			serverSPKI = digest(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
			continue
		}
		kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || (kind != "application/jwk-set+json" && kind != "application/json") || response.Header.Get("Content-Encoding") != "" {
			return "", errors.New("invalid Kaname public signing key content type")
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, (16<<10)+1))
		if err != nil {
			return "", errors.New("unavailable Kaname public signing keys")
		}
		_, err = ioricred.NewKanameJWKSVerifier(ioricred.Config{
			Issuer: platformLoginIssuer, Audience: platformLoginOrigin, PortalClientID: clientID,
		}, raw)
		if err != nil {
			return "", errors.New("invalid Kaname ES256 public signing keys")
		}
	}
	return serverSPKI, nil
}

// Reject extra or untyped data at the publication boundary. This ConfigMap is
// intentionally public and must never become a transport for credentials.
func validAuthorizationProfile(raw string) bool {
	var profile projectionReadback
	if len(raw) > maxJSON || json.Unmarshal([]byte(raw), &profile) != nil || profile.Version != 2 ||
		profile.InstallationID != platformInstallationID || profile.AuthMount != projectionAuth ||
		!validSPKIHash(profile.ServerSPKISHA256) || len(profile.ProfileDigest) != 71 || profile.ProfileDigest[:7] != "sha256:" ||
		!validSPKIHash(profile.ProfileDigest[7:]) || !mountID.MatchString(profile.JWTMountAccessor) ||
		!mountID.MatchString(profile.JWTWorkloadMountAccessor) || profile.JWTMountAccessor == profile.JWTWorkloadMountAccessor ||
		len(profile.HumanTokenPolicies) != 2 || profile.HumanTokenPolicies["installationId"] != platformInstallationID ||
		!kanameauthority.ValidInteractiveOAuthClientID(profile.HumanTokenPolicies["clientId"]) || len(profile.Workloads) != 2 {
		return false
	}
	seen := map[string]bool{profile.ServerSPKISHA256: true}
	for _, a := range projectionAccessors {
		purpose := a.purpose
		if purpose == "profile" {
			purpose = "profileRead"
		}
		roles := profile.Workloads[a.stage]
		binding := roles[purpose]
		if len(roles) != 2 || binding.Role != a.name() || binding.Policy != a.name() || !entityID.MatchString(binding.EntityID) ||
			binding.EntityID == nilProjectionID || !validSPKIHash(binding.CertificateSPKISHA256) ||
			seen[binding.EntityID] || seen[binding.CertificateSPKISHA256] {
			return false
		}
		seen[binding.EntityID] = true
		seen[binding.CertificateSPKISHA256] = true
	}
	encoded, err := json.Marshal(profile)
	return err == nil && string(encoded) == raw
}
