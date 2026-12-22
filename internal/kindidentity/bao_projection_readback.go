// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

const projectionReadbackVersion = 3

type projectionReadbackRole struct {
	Role           string `json:"role"`
	Policy         string `json:"policy"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"serviceAccount"`
	Audience       string `json:"audience"`
}

type projectionReadback struct {
	Version                  int                                          `json:"version"`
	AuthMount                string                                       `json:"authMount"`
	ServerSPKISHA256         string                                       `json:"serverSpkiSha256"`
	InstallationID           string                                       `json:"installationId"`
	ProfileDigest            string                                       `json:"profileDigest"`
	JWTMountAccessor         string                                       `json:"jwtMountAccessor"`
	JWTWorkloadMountAccessor string                                       `json:"jwtWorkloadMountAccessor"`
	Subjects                 struct{}                                     `json:"subjects"`
	Workloads                map[string]map[string]projectionReadbackRole `json:"workloads"`
	HumanTokenPolicies       map[string]string                            `json:"humanTokenPolicies"`
}

type projectionPublicRead func(context.Context, string) (map[string]any, error)

// verifiedProjectionProfile verifies the Kubernetes Auth roles and projection
// policies installed by bootstrap. The caller verifies the JWT configuration,
// OAuth enrollment and the OpenBao serving certificate.
func verifiedProjectionProfile(ctx context.Context, read projectionPublicRead, profileDigest, serverSPKI, clientID string) ([]byte, error) {
	if ctx == nil || read == nil || !validProjectionDigest(profileDigest) ||
		!validSPKIHash(serverSPKI) || !kanameauthority.ValidInteractiveOAuthClientID(clientID) {
		return nil, errors.New("invalid OpenBao projection readback inputs")
	}

	humanAccessor, err := read.mount(ctx, platformLoginHumanMount, "jwt")
	if err != nil {
		return nil, err
	}
	workloadAccessor, err := read.mount(ctx, platformLoginWorkloadMount, "jwt")
	if err != nil {
		return nil, err
	}
	if _, err := read.mount(ctx, projectionAuth, "kubernetes"); err != nil {
		return nil, err
	}
	if humanAccessor == workloadAccessor {
		return nil, errors.New("OpenBao projection requires separate human and workload JWT mounts")
	}

	profile := projectionReadback{
		Version: projectionReadbackVersion, AuthMount: projectionAuth, ServerSPKISHA256: serverSPKI, InstallationID: platformInstallationID,
		ProfileDigest: profileDigest, JWTMountAccessor: humanAccessor, JWTWorkloadMountAccessor: workloadAccessor,
		Workloads:          map[string]map[string]projectionReadbackRole{"proof": {}, "reconcile": {}},
		HumanTokenPolicies: map[string]string{"installationId": platformInstallationID, "clientId": clientID},
	}
	for _, access := range projectionAccessors {
		binding := access.binding()
		if err := read.kubernetesRole(ctx, access.path(), binding); err != nil {
			return nil, err
		}
		if err := read.policy(ctx, access, humanAccessor); err != nil {
			return nil, err
		}
		profile.Workloads[access.stage][access.profilePurpose()] = binding
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(profile)
}

func validProjectionDigest(value string) bool {
	hash, ok := strings.CutPrefix(value, "sha256:")
	return ok && validSPKIHash(hash)
}

func (read projectionPublicRead) get(ctx context.Context, path string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := read(ctx, path)
	if err != nil || len(data) == 0 {
		return nil, fmt.Errorf("could not read OpenBao public configuration at %s", path)
	}
	return data, nil
}

func (read projectionPublicRead) mount(ctx context.Context, name, kind string) (string, error) {
	data, err := read.get(ctx, "sys/mounts/auth/"+name)
	if err != nil {
		return "", err
	}
	accessor, _ := data["accessor"].(string)
	config, _ := data["config"].(map[string]any)
	if !mountID.MatchString(accessor) || !strings.HasPrefix(accessor, "auth_"+kind+"_") ||
		data["type"] != kind || data["local"] != false ||
		(config["token_type"] != "service" && config["token_type"] != "default-service") ||
		!projectionEmptyLists(config, "audit_non_hmac_request_keys", "audit_non_hmac_response_keys") ||
		(kind == "jwt" && config["case_sensitive_alias"] != true) {
		return "", fmt.Errorf("unexpected OpenBao auth mount %s", name)
	}
	return accessor, nil
}

func (read projectionPublicRead) kubernetesRole(ctx context.Context, path string, binding projectionReadbackRole) error {
	data, err := read.get(ctx, path)
	if err != nil {
		return err
	}
	if !baoAuditSingleton(data["bound_service_account_names"], binding.ServiceAccount) ||
		!baoAuditSingleton(data["bound_service_account_namespaces"], binding.Namespace) ||
		data["bound_service_account_namespace_selector"] != "" || data["audience"] != binding.Audience ||
		data["alias_name_source"] != FoundationTokenAliasSource || !baoAuditSingleton(data["token_policies"], binding.Policy) ||
		data["token_type"] != projectionTokenType || data["token_no_default_policy"] != true || data["token_strictly_bind_ip"] != false ||
		!projectionEmptyLists(data, "token_bound_cidrs", "bound_cidrs") {
		return fmt.Errorf("unexpected OpenBao Kubernetes identity or privileges for %s", binding.Role)
	}
	if !projectionEmptyLists(data, "policies") && !baoAuditSingleton(data["policies"], binding.Policy) {
		return fmt.Errorf("unexpected OpenBao legacy token policy for %s", binding.Role)
	}
	for field, expected := range map[string]int64{
		"token_ttl": projectionTokenTTL, "token_max_ttl": projectionTokenTTL, "token_explicit_max_ttl": projectionTokenTTL,
		"token_period": 0, "token_num_uses": 0,
	} {
		if !projectionNumber(data[field], expected) {
			return fmt.Errorf("unexpected OpenBao token setting %s for %s", field, binding.Role)
		}
	}
	for field, expected := range map[string]int64{"ttl": projectionTokenTTL, "max_ttl": projectionTokenTTL, "period": 0} {
		if legacy, found := data[field]; found && !projectionNumber(legacy, expected) {
			return fmt.Errorf("unexpected OpenBao legacy token setting %s for %s", field, binding.Role)
		}
	}
	return nil
}

func (read projectionPublicRead) policy(ctx context.Context, binding projectionAccess, humanAccessor string) error {
	role := binding.name()
	data, err := read.get(ctx, "sys/policies/acl/"+role)
	if err != nil {
		return err
	}
	policy, _ := data["policy"].(string)
	if data["name"] != role || policy == "" || len(policy) > maxJSON {
		return fmt.Errorf("unexpected OpenBao policy for %s", role)
	}
	expected, err := json.Marshal(map[string]any{"path": projectionPaths(binding)})
	if err != nil {
		return errors.New("cannot encode expected OpenBao projection ACL")
	}
	expected, err = jcs.Transform(bytes.ReplaceAll(expected, []byte(jwtAccessor), []byte(humanAccessor)))
	if err != nil {
		return errors.New("cannot encode expected OpenBao projection ACL")
	}
	actual, err := jcs.Transform([]byte(policy))
	if err != nil || !bytes.Equal(actual, expected) {
		return fmt.Errorf("unexpected OpenBao ACL for %s", role)
	}
	return nil
}

func projectionEmptyLists(data map[string]any, fields ...string) bool {
	for _, field := range fields {
		if value := data[field]; value != nil && !reflect.DeepEqual(value, []any{}) {
			return false
		}
	}
	return true
}

func projectionNumber(value any, expected int64) bool {
	switch value := value.(type) {
	case float64:
		return value == float64(expected)
	case json.Number:
		number, err := value.Int64()
		return err == nil && number == expected
	case int:
		return int64(value) == expected
	case int64:
		return value == expected
	default:
		return false
	}
}
