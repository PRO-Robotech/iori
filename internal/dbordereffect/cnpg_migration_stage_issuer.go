// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const CNPGMigrationStageRolePrefix = "iori-db-migration-stage-"
const cnpgMigrationStageTokenTTL = 5 * time.Second

// CNPGMigrationStagePolicy derives the literal native token role and policy
// from a checked lease and action. Its name and HCL contain only public scope.
func CNPGMigrationStagePolicy(claim CNPGMigrationStageClaim) (name, policy string, err error) {
	expected, err := CNPGMigrationStageRecipientPath(claim.Record, claim.Action, claim.RecipientUID)
	if err != nil || expected != claim.Path {
		return "", "", dborderowner.ErrDenied
	}
	capability := "read"
	switch claim.Action {
	case CNPGMigrationStageCreate:
		capability = "create"
	case CNPGMigrationStageDestroy:
		capability = "update"
	}
	id := sha256.Sum256([]byte("iori/database/cnpg/stage-role/v1\x00" + claim.Namespace + "\x00" +
		string(claim.Action) + "\x00" + expected))
	if claim.Action == CNPGMigrationStageCreate && claim.RecipientUID != "" {
		// KV classifies a data write after the metadata POST as an update.
		// Pin the complete options object so the credential still only creates
		// version 1, even when the underlying key already has metadata.
		return CNPGMigrationStageRolePrefix + hex.EncodeToString(id[:16]), fmt.Sprintf(`path %q {
  capabilities = ["create", "update"]
  required_parameters = ["options", "data"]
  allowed_parameters = {
    "options" = [{"cas" = "0"}]
    "data" = []
  }
}
`, expected), nil
	}
	if claim.Action == CNPGMigrationStagePrepare {
		return CNPGMigrationStageRolePrefix + hex.EncodeToString(id[:16]), fmt.Sprintf(`path %q {
  capabilities = ["create", "update"]
  required_parameters = ["cas_required", "max_versions", "delete_version_after"]
  allowed_parameters = {
    "cas_required" = [true]
    "max_versions" = ["1"]
    "delete_version_after" = []
  }
}
`, expected), nil
	}
	return CNPGMigrationStageRolePrefix + hex.EncodeToString(id[:16]),
		fmt.Sprintf("path %q { capabilities = [%q] }\n", expected, capability), nil
}

type CNPGMigrationStageIssuerConfig struct {
	InstallationID   string
	Vault            vaultkv.Endpoint
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	ReadLease        func(context.Context, CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error)
	// Credentials obtains the enrolled platform controller's scoped
	// Kubernetes-authenticated credential for a native control path.
	Credentials func(context.Context, CNPGMigrationStageClaim, string, string) (OpenBaoBindingNativeRequestCredential, error)
}

type CNPGMigrationStageIssuer struct {
	config CNPGMigrationStageIssuerConfig
	origin url.URL
	client *http.Client
}

func NewCNPGMigrationStageIssuer(config CNPGMigrationStageIssuerConfig) (*CNPGMigrationStageIssuer, error) {
	if !jwsv1.ValidID(config.InstallationID) || config.Vault.Validate() != nil || config.Vault.KVMount != CNPGMigrationStagingMount ||
		config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		config.ServerSPKISHA256 == ([sha256.Size]byte{}) || config.Timeout <= 0 || config.ReadLease == nil || config.Credentials == nil {
		return nil, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(config.Vault.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	config.Timeout = min(config.Timeout, vaultkv.MaxOperationTime)
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: config.RootCAs.Clone(), Timeout: config.Timeout})
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != config.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &CNPGMigrationStageIssuer{config: config, origin: *origin, client: client}, nil
}

func (i *CNPGMigrationStageIssuer) Close() {
	if i != nil && i.client != nil {
		i.client.CloseIdleConnections()
	}
}

// Issue verifies the exact control row and both native OpenBao records before
// exchanging an already authenticated machine request for a single-use token.
func (i *CNPGMigrationStageIssuer) Issue(ctx context.Context, claim CNPGMigrationStageClaim) (CNPGMigrationStageGrant, error) {
	var empty CNPGMigrationStageGrant
	if i == nil || i.client == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if claim.Namespace != i.config.Vault.Namespace ||
		claim.Record.Request.Key.Database.Order.Key.Scope.InstallationID != i.config.InstallationID {
		return empty, dborderowner.ErrDenied
	}
	name, policy, err := CNPGMigrationStagePolicy(claim)
	if err != nil {
		return empty, err
	}
	check := func() error {
		current, err := i.config.ReadLease(ctx, claim.Record.Request)
		if err != nil || ctx.Err() != nil {
			return migrationBrokerError(err)
		}
		nowPath, err := CNPGMigrationStageRecipientPath(current, claim.Action, claim.RecipientUID)
		if err != nil || current != claim.Record || nowPath != claim.Path {
			return dborderowner.ErrDenied
		}
		return nil
	}
	if err := check(); err != nil {
		return empty, err
	}
	if err := i.ensureOpenBaoRole(ctx, claim, name, policy); err != nil {
		return empty, migrationBrokerError(err)
	}
	if err := i.confirmOpenBaoRole(ctx, claim, name, policy); err != nil {
		return empty, err
	}
	if err := check(); err != nil {
		return empty, err
	}

	started := time.Now()
	until := started.Add(cnpgMigrationStageTokenTTL)
	if claim.Record.Phase != CNPGMigrationClosing {
		until = earlierOpenBaoTime(until, claim.Record.Request.ExpiresAt)
	}
	if deadline, ok := ctx.Deadline(); ok {
		until = earlierOpenBaoTime(until, deadline)
	}
	ttl := until.Sub(started).Truncate(time.Second)
	if ttl < time.Second {
		return empty, dborderowner.ErrUnavailable
	}
	native, err := i.nativeRequest(ctx, claim, http.MethodPost, openBaoNativeCreate+name, nativeOpenBaoScalarCreateBody(name, ttl))
	if err != nil {
		return empty, err
	}
	token, _, actualLifetime := nativeOpenBaoCreated(native, name, ttl)
	expires := started.Add(actualLifetime)
	if token == "" || !time.Now().Before(expires) {
		return empty, dborderowner.ErrUnavailable
	}
	if err := i.confirmOpenBaoRole(ctx, claim, name, policy); err != nil {
		return empty, err
	}
	if err := check(); err != nil {
		return empty, err
	}
	if !time.Now().Before(expires) || ctx.Err() != nil {
		return empty, dborderowner.ErrDenied
	}
	return CNPGMigrationStageGrant{Claim: claim, Token: token, ExpiresAt: expires}, nil
}

func (i *CNPGMigrationStageIssuer) ensureOpenBaoRole(ctx context.Context, claim CNPGMigrationStageClaim, name, policy string) error {
	for _, record := range []struct {
		path string
		body map[string]any
	}{
		{"sys/policies/acl/" + name, map[string]any{"policy": policy, "cas": "-1", "cas_required": true}},
		{"auth/token/roles/" + name, map[string]any{
			"allowed_policies": name, "disallowed_policies": "default", "orphan": true, "renewable": false,
			"token_type": "service", "token_no_default_policy": true, "token_num_uses": "1", "token_explicit_max_ttl": "5s",
		}},
	} {
		_, err := i.nativeRequest(ctx, claim, http.MethodGet, record.path, nil)
		if errors.Is(err, dborderowner.ErrNotFound) {
			// A lost write response is recovered by the independent readback.
			_, _ = i.nativeRequest(ctx, claim, http.MethodPost, record.path, record.body)
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (i *CNPGMigrationStageIssuer) confirmOpenBaoRole(ctx context.Context, claim CNPGMigrationStageClaim, name, expectedPolicy string) error {
	policy, err := i.nativeRequest(ctx, claim, http.MethodGet, "sys/policies/acl/"+name, nil)
	if err != nil {
		return err
	}
	data, _ := policy["data"].(map[string]any)
	if data["name"] != name || data["policy"] != expectedPolicy || data["version"] != json.Number("1") ||
		data["cas_required"] != true || data["expiration"] != nil ||
		data["allow_wildcards_in_identity_templates"] != false || data["allow_slashes_in_identity_templates"] != false {
		return dborderowner.ErrDenied
	}
	role, err := i.nativeRequest(ctx, claim, http.MethodGet, "auth/token/roles/"+name, nil)
	if err != nil {
		return err
	}
	r, _ := role["data"].(map[string]any)
	if r["name"] != name || !nativeOpenBaoPolicy(r["allowed_policies"], name) || !nativeOpenBaoPolicy(r["disallowed_policies"], "default") ||
		!nativeOpenBaoEmptyPolicies(r["allowed_policies_glob"]) || !nativeOpenBaoEmptyPolicies(r["disallowed_policies_glob"]) ||
		!nativeOpenBaoEmptyPolicies(r["allowed_entity_aliases"]) || !nativeOpenBaoEmptyPolicies(r["token_bound_cidrs"]) ||
		!nativeOpenBaoEmptyPolicies(r["bound_cidrs"]) || (r["token_strictly_bind_ip"] != nil && r["token_strictly_bind_ip"] != false) ||
		r["orphan"] != true || r["renewable"] != false || r["token_no_default_policy"] != true || r["token_type"] != "service" ||
		r["token_num_uses"] != json.Number("1") || r["path_suffix"] != "" || r["period"] != json.Number("0") ||
		r["token_period"] != json.Number("0") || r["token_explicit_max_ttl"] != json.Number("5") ||
		(r["explicit_max_ttl"] != nil && r["explicit_max_ttl"] != json.Number("0") && r["explicit_max_ttl"] != json.Number("5")) {
		return dborderowner.ErrDenied
	}
	return nil
}

func (i *CNPGMigrationStageIssuer) nativeRequest(ctx context.Context, claim CNPGMigrationStageClaim, method, path string,
	value any,
) (map[string]any, error) {
	credential, err := i.config.Credentials(ctx, claim, method, path)
	if err != nil {
		return nil, migrationBrokerError(err)
	}
	now := time.Now()
	if credential.Namespace != claim.Namespace || credential.Path != path || !now.Before(credential.ExpiresAt) ||
		credential.ExpiresAt.Sub(now) > maxOpenBaoBindingTTL || len(credential.Token) > maxOpenBaoBindingToken ||
		!openBaoBindingToken.MatchString(credential.Token) {
		return nil, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancel()
	var body []byte
	if value != nil {
		body, err = json.Marshal(value)
		defer clear(body)
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
	}
	endpoint := i.origin
	endpoint.Path = "/v1/" + path
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("X-Vault-Token", credential.Token)
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("Cache-Control", "no-store")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	if claim.Namespace != "" {
		request.Header.Set("X-Vault-Namespace", claim.Namespace)
	}
	response, err := i.client.Do(request)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNoContent:
		if method == http.MethodPost {
			return nil, ctx.Err()
		}
		return nil, dborderowner.ErrUnavailable
	case http.StatusNotFound:
		if method == http.MethodGet {
			return nil, dborderowner.ErrNotFound
		}
		return nil, dborderowner.ErrUnavailable
	case http.StatusForbidden:
		return nil, dborderowner.ErrDenied
	default:
		return nil, dborderowner.ErrUnavailable
	}
	const limit = 32 << 10
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	var packet map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&packet) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return nil, dborderowner.ErrUnavailable
	}
	if auth, ok := packet["auth"].(map[string]any); ok && auth["client_token"] == credential.Token {
		return nil, dborderowner.ErrDenied
	}
	return packet, nil
}
