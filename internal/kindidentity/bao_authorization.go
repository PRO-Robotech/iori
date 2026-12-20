// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

const (
	authorizationTokenFile = "/var/run/iori/bao-portal-auth/authorization-token"
	vaultPortalClient      = "iori-cli-vault"
	vaultPortalCallback    = "https://iori-vault-portal.prt-iori.svc.cluster.local/cli/v1/oauth/callback"
)

// ReconcileOpenBaoAuthorization verifies the installed login and projection
// roles, activates the deferred human role and seals the public profile.
func ReconcileOpenBaoAuthorization(ctx context.Context, origin string) error {
	api, err := openPlatformAPIOrigin(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	active, err := api.consumerCANamespaceActive(ctx, "prt-iori")
	if err != nil || !active {
		return err
	}
	target, err := api.readPublicTrust(ctx, projectionProfileMap)
	if err != nil {
		return err
	}
	if target.Metadata.Labels["iori.pro-robotech.io/installation-id"] != platformInstallationID ||
		(!target.Immutable && len(target.Data) != 0) {
		return errors.New("invalid reservation for the OpenBao authorization profile")
	}
	receipt, err := api.readVaultEnrollment(ctx)
	if err != nil {
		return err
	}
	pins, err := api.readPublicTrust(ctx, projectionPublicMap)
	if err != nil || !pins.Immutable || !validProjectionPins(pins.Data) {
		return errors.New("missing or invalid immutable projection public keys")
	}
	cas := make(map[string]string)
	for _, name := range []string{"openbao-server", "kaname-server", "projection-client"} {
		raw, err := readProjected(filepath.Join(consumerCATrustDir, name+".ca.crt"))
		if err != nil {
			return fmt.Errorf("missing public %s trust", name)
		}
		cas[name] = string(raw)
	}
	clientID := receipt.Data["client-id"]
	serverSPKI, err := checkPlatformServers(ctx, cas["openbao-server"], cas["kaname-server"], clientID)
	if err != nil {
		return err
	}
	_, profile, _, _, err := platformLoginDigests(cas["kaname-server"])
	if err != nil {
		return err
	}

	session, close, err := openPlatformKubernetesSession(ctx, authorizationControllerRole(), authorizationTokenFile)
	if err != nil {
		return err
	}
	defer close()
	read, write := authorizationRoleAccess(session, clientID)
	if err := activatePlatformLogin(ctx, read, write, cas["kaname-server"], clientID); err != nil {
		return err
	}
	raw, err := verifiedProjectionProfile(ctx, read, cas["projection-client"], profile, serverSPKI, clientID, pins.Data)
	if err != nil {
		return err
	}
	for _, input := range []publishedConfigMap{receipt, pins, target} {
		current, err := api.readPublicTrust(ctx, input.Metadata.Name)
		if err != nil || current.Immutable != input.Immutable || current.Metadata.UID != input.Metadata.UID ||
			current.Metadata.ResourceVersion != input.Metadata.ResourceVersion {
			return errors.New("public authorization inputs changed during activation")
		}
	}
	return api.publishPublicTrust(ctx, projectionProfileMap, map[string]string{"profile.json": string(raw)})
}

func authorizationRoleAccess(session platformKubernetesSession, clientID string) (
	func(context.Context, string) (map[string]any, error), func(context.Context, string, map[string]any) error,
) {
	paths := make(map[string]bool)
	for _, rule := range authorizationControllerRules() {
		paths[rule.path] = true
	}
	read := func(ctx context.Context, path string) (map[string]any, error) {
		if !paths[path] {
			return nil, errors.New("unexpected authorization read path")
		}
		data, err := session.call(ctx, http.MethodGet, path, nil)
		if path == platformHumanRolePath && errors.Is(err, errPlatformPortalNotFound) {
			return nil, errPlatformRoleMissing
		}
		return data, err
	}
	write := func(ctx context.Context, path string, body map[string]any) error {
		expected, err := platformHumanRole(clientID)
		if err != nil || path != platformHumanRolePath || !reflect.DeepEqual(expected, body) {
			return errors.New("unexpected human JWT role write")
		}
		payload, err := json.Marshal(body)
		if err != nil {
			return errors.New("cannot encode the deferred JWT role")
		}
		_, err = session.call(ctx, http.MethodPost, path, payload)
		return err
	}
	return read, write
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
