// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const projectionAuth = "iori-projection-cert"

type projectionAccess struct {
	stage, purpose string
}

func (a projectionAccess) name() string {
	return "iori-projection-" + a.stage + "-" + a.purpose
}

var projectionAccessors = [...]projectionAccess{
	{"proof", "metadata"}, {"proof", "profile"}, {"reconcile", "metadata"}, {"reconcile", "profile"},
}

func authorizationControllerRole() FoundationRole {
	platform := FoundationAuditor()
	return FoundationRole{Name: "openbao-platform-authorization", Namespace: platform.Namespace, ServiceAccount: platform.ServiceAccount}
}

func authorizationControllerRules() []foundationACLRule {
	rules := []foundationACLRule{
		{path: platformHumanRolePath, capabilities: foundationCreateRead},
		{path: platformWorkloadRolePath},
		{path: "auth/" + platformLoginHumanMount + "/config"},
		{path: "auth/" + platformLoginWorkloadMount + "/config"},
		{path: "sys/mounts/auth/" + platformLoginHumanMount},
		{path: "sys/mounts/auth/" + platformLoginWorkloadMount},
		{path: "sys/mounts/auth/" + projectionAuth},
	}
	for _, binding := range projectionAccessors {
		name := binding.name()
		rules = append(rules,
			foundationACLRule{path: "auth/" + projectionAuth + "/certs/" + name},
			foundationACLRule{path: "sys/policies/acl/" + name},
			foundationACLRule{path: entityPrefix + name},
		)
	}
	return rules
}

// The initial identities are closed over the four issuer roles. There is no
// operator-supplied API path, policy document or credential in the inputs.
func (b baoClient) provisionApplications(ctx context.Context, token string, anchors map[string]string, profile kindPKIProfile) error {
	if err := validateKindAnchors(anchors, time.Now(), profile); err != nil {
		return err
	}
	jwt, err := platformJWTPlan(anchors["kaname-server.ca.crt"])
	if err != nil {
		return err
	}
	plan, err := projectionPlan(jwt, anchors["projection-client.ca.crt"], profile)
	if err != nil {
		return err
	}
	return b.configure(ctx, plan, token)
}

func projectionPlan(jwt []baoRequest, ca string, profile kindPKIProfile) ([]baoRequest, error) {
	if len(jwt) != 5 || ca == "" {
		return nil, errors.New("incomplete OpenBao login profile")
	}
	for i, path := range requestPaths()[1:6] {
		if jwt[i].Path != path {
			return nil, errors.New("unexpected OpenBao JWT configuration order")
		}
	}
	var writes []baoRequest
	var invalid bool
	write := func(path string, value any) {
		data, err := json.Marshal(value)
		if err != nil {
			invalid = true
			return
		}
		writes = append(writes, baoRequest{Path: path, Data: data})
	}
	kv := map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}
	write("sys/mounts/iori-kv", kv)
	writes = append(writes, jwt...)
	certAuth := map[string]any{
		"type": "cert", "local": false,
		"config": map[string]any{"case_sensitive_alias": true, "token_type": "service", "default_lease_ttl": "30s", "max_lease_ttl": "30s"},
	}
	if profile == fullKindPKIProfile {
		write("sys/mounts/iori-d5-kv", kv)
		write("sys/auth/iori-d5-cert", certAuth)
	}
	write("sys/auth/"+projectionAuth, certAuth)
	for _, binding := range projectionAccessors {
		name := binding.name()
		purpose := binding.purpose
		if purpose == "profile" {
			purpose = "profileRead"
		}
		policy, err := json.Marshal(map[string]any{"path": projectionPaths(binding)})
		if err != nil {
			return nil, errors.New("cannot encode OpenBao authorization policy")
		}
		write("sys/policies/acl/"+name, map[string]string{"policy": string(policy)})
		write("auth/"+projectionAuth+"/certs/"+name, map[string]any{
			"certificate": ca, "allowed_common_names": []string{name}, "token_policies": []string{name},
			"token_type": "service", "token_num_uses": 0, "token_no_default_policy": true,
			"token_ttl": 30, "token_max_ttl": 30, "token_explicit_max_ttl": 30, "token_period": 0,
		})
		write(entityPrefix+name, map[string]any{
			"metadata": map[string]string{"iori_workload": binding.stage, "iori_purpose": purpose},
			"policies": []string{}, "disabled": false,
		})
		write(aliasPath, map[string]string{"name": name, "canonical_id": entityMarker(name), "mount_accessor": certAccessor})
	}
	for _, step := range foundationRoleWrites(authorizationControllerRole(), authorizationControllerRules()) {
		write(step.path, step.data)
	}
	if invalid {
		return nil, errors.New("cannot encode OpenBao application bootstrap")
	}
	return writes, nil
}

func projectionPaths(binding projectionAccess) map[string]any {
	out := make(map[string]any)
	if binding.purpose == "metadata" {
		grants := []string{"read"}
		if binding.stage == "reconcile" {
			grants = append(grants, "create", "update")
		}
		for _, pattern := range []string{"iori-workload-v1-soc*", "iori-human-v1-" + digest([]byte(platformInstallationID)) + "-usr*"} {
			out["sys/policies/acl/"+pattern] = map[string]any{"capabilities": grants}
		}
		return out
	}
	for _, mount := range []string{"iori-kind", "iori-workload"} {
		for _, path := range []string{"sys/mounts/auth/" + mount, "auth/" + mount + "/config", "auth/" + mount + "/role/kaname"} {
			out[path] = map[string]any{"capabilities": []string{"read"}}
		}
	}
	out["identity/lookup/entity"] = map[string]any{
		"capabilities": []string{"update"}, "required_parameters": []string{"alias_mount_accessor", "alias_name"},
		"allowed_parameters": map[string][]string{"alias_mount_accessor": {jwtAccessor}, "alias_name": {"usr*"}},
	}
	return out
}
