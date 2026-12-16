// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
)

type baoRequest struct {
	Path string          `json:"path"`
	Data json.RawMessage `json:"data"`
}

const (
	jwtAccessor  = "{{iori:auth-accessor:iori-kind}}"
	certAccessor = "{{iori:auth-accessor:iori-projection-cert}}"
	entityPrefix = "identity/entity/name/"
	aliasPath    = "identity/entity-alias"
)

var entityID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var mountID = regexp.MustCompile(`^auth_(jwt|cert)_[A-Za-z0-9_-]{6,96}$`)

func requestPaths() []string {
	paths := []string{"sys/mounts/iori-kv", "sys/auth/iori-kind", "sys/auth/iori-workload", "auth/iori-kind/config", "auth/iori-workload/config", "auth/iori-workload/role/kaname",
		"sys/mounts/iori-d5-kv", "sys/auth/iori-d5-cert", "sys/auth/iori-projection-cert"}
	for _, suffix := range []string{"proof-metadata", "proof-profile", "reconcile-metadata", "reconcile-profile", "install-readback"} {
		role := "iori-projection-" + suffix
		paths = append(paths, "sys/policies/acl/"+role, "auth/iori-projection-cert/certs/"+role)
		if suffix != "install-readback" {
			paths = append(paths, entityPrefix+role, aliasPath)
		}
	}
	return paths
}

// The postStart hook accepts only the closed Kind installation sequence. In
// particular, an input cannot select an HTTP destination or issue tokens.
func readBootstrapPlan(dir string) ([]baoRequest, error) {
	plan := []baoRequest{{Path: "sys/mounts/iori-kv", Data: json.RawMessage(`{"type":"kv","options":{"version":"2"}}`)}}
	for _, file := range []string{"jwt.json", "d5.json"} {
		raw, err := readProjected(filepath.Join(dir, file))
		if err != nil {
			return nil, errors.New("missing OpenBao installation profile")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var requests []baoRequest
		if dec.Decode(&requests) != nil || dec.Decode(new(any)) != io.EOF || len(requests) == 0 || (file == "jwt.json" && len(requests) != 5) {
			return nil, errors.New("invalid OpenBao installation profile")
		}
		plan = append(plan, requests...)
	}
	paths := requestPaths()
	if len(paths) != len(plan) {
		return nil, errors.New("incomplete OpenBao installation sequence")
	}
	for i, step := range plan {
		var data map[string]json.RawMessage
		if step.Path != paths[i] || json.Unmarshal(step.Data, &data) != nil || len(data) == 0 {
			return nil, errors.New("unexpected OpenBao installation request")
		}
		if step.Path == aliasPath {
			role := strings.TrimPrefix(paths[i-1], entityPrefix)
			var binding struct {
				Name  string `json:"name"`
				ID    string `json:"canonical_id"`
				Mount string `json:"mount_accessor"`
			}
			if len(data) != 3 || json.Unmarshal(step.Data, &binding) != nil || binding.Name != role || binding.Mount != certAccessor || binding.ID != entityMarker(role) {
				return nil, errors.New("invalid initial OpenBao certificate association")
			}
		} else if strings.Contains(string(step.Data), "{{iori:") {
			if !strings.HasPrefix(step.Path, "sys/policies/acl/iori-projection-") || !strings.HasSuffix(step.Path, "-profile") ||
				bytes.Count(step.Data, []byte("{{iori:")) != 1 || !bytes.Contains(step.Data, []byte(jwtAccessor)) {
				return nil, errors.New("unknown OpenBao installation reference")
			}
		}
	}
	return plan, nil
}

func entityMarker(role string) string { return "{{iori:entity-id:" + role + "}}" }

func (b baoClient) accessor(ctx context.Context, token, mount, kind string) (string, error) {
	var result struct {
		Data struct {
			Accessor string `json:"accessor"`
			Type     string `json:"type"`
		} `json:"data"`
	}
	if err := b.call(ctx, http.MethodGet, "sys/mounts/auth/"+mount, token, nil, &result); err != nil {
		return "", err
	}
	if !mountID.MatchString(result.Data.Accessor) || !strings.HasPrefix(result.Data.Accessor, "auth_"+kind+"_") || result.Data.Type != kind {
		return "", errors.New("invalid OpenBao authentication mount identity")
	}
	return result.Data.Accessor, nil
}

func (b baoClient) configure(ctx context.Context, plan []baoRequest, token string) error {
	var jwtMount, certMount, entity, role string
	for _, step := range plan {
		if step.Path == FoundationKVConfigPath {
			if err := b.requirePlatformCAS(ctx, token, step.Data); err != nil {
				return err
			}
			continue
		}
		payload := step.Data
		if bytes.Contains(payload, []byte(jwtAccessor)) {
			payload = bytes.ReplaceAll(payload, []byte(jwtAccessor), []byte(jwtMount))
		}
		if step.Path == aliasPath {
			if entity == "" || role == "" || certMount == "" {
				return errors.New("missing initial OpenBao association")
			}
			payload = bytes.ReplaceAll(payload, []byte(entityMarker(role)), []byte(entity))
			payload = bytes.ReplaceAll(payload, []byte(certAccessor), []byte(certMount))
			entity, role = "", ""
		}
		if bytes.Contains(payload, []byte("{{iori:")) {
			return errors.New("unresolved OpenBao installation reference")
		}
		var response struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		var output any
		if strings.HasPrefix(step.Path, entityPrefix) {
			output = &response
		}
		if err := b.call(ctx, http.MethodPost, step.Path, token, payload, output); err != nil {
			return err
		}
		var err error
		switch {
		case step.Path == "sys/auth/iori-kind":
			jwtMount, err = b.accessor(ctx, token, "iori-kind", "jwt")
		case step.Path == "sys/auth/iori-projection-cert":
			certMount, err = b.accessor(ctx, token, "iori-projection-cert", "cert")
		case strings.HasPrefix(step.Path, entityPrefix):
			if !entityID.MatchString(response.Data.ID) {
				return errors.New("invalid initial OpenBao entity identity")
			}
			entity, role = response.Data.ID, strings.TrimPrefix(step.Path, entityPrefix)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
