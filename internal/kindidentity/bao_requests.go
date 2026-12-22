// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

type baoRequest struct {
	Path string          `json:"path"`
	Data json.RawMessage `json:"data"`
}

const jwtAccessor = "{{iori:auth-accessor:iori-kind}}"

var entityID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var mountID = regexp.MustCompile(`^auth_(jwt|kubernetes)_[A-Za-z0-9_-]{6,96}$`)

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
	var jwtMount string
	for _, step := range plan {
		if step.Path == FoundationKVConfigPath {
			if err := b.requirePlatformCAS(ctx, token, step.Data); err != nil {
				return err
			}
			continue
		}
		payload := step.Data
		if bytes.Contains(payload, []byte(jwtAccessor)) {
			if jwtMount == "" {
				return errors.New("missing initial OpenBao JWT mount identity")
			}
			payload = bytes.ReplaceAll(payload, []byte(jwtAccessor), []byte(jwtMount))
		}
		if bytes.Contains(payload, []byte("{{iori:")) {
			return errors.New("unresolved OpenBao installation reference")
		}
		if err := b.call(ctx, http.MethodPost, step.Path, token, payload, nil); err != nil {
			return err
		}
		if step.Path == "sys/auth/"+platformLoginHumanMount {
			var err error
			jwtMount, err = b.accessor(ctx, token, platformLoginHumanMount, "jwt")
			if err != nil {
				return err
			}
		}
	}
	return nil
}
