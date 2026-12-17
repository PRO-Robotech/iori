// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	platformHumanConfigPath  = "auth/" + platformLoginHumanMount + "/config"
	platformHumanRolePath    = "auth/" + platformLoginHumanMount + "/role/" + platformLoginRole
	platformWorkloadRolePath = "auth/" + platformLoginWorkloadMount + "/role/" + platformLoginRole
)

// The caller maps only a confirmed absence at platformHumanRolePath to this error.
var errPlatformRoleMissing = errors.New("OpenBao human JWT role is absent")

func activatePlatformLogin(ctx context.Context, read func(context.Context, string) (map[string]any, error),
	write func(context.Context, string, map[string]any) error, kanameCA, clientID string,
) error {
	if ctx == nil || read == nil {
		return errors.New("OpenBao JWT activation requires a context and profile reader")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	config, err := platformLoginJWTConfig(kanameCA)
	if err != nil {
		return err
	}
	humanRole, err := platformHumanRole(clientID)
	if err != nil {
		return err
	}
	humanReadback, err := platformJWTReadbackForRole(humanRole)
	if err != nil {
		return err
	}
	workloadReadback, err := platformJWTReadbackForRole(platformWorkloadRole())
	if err != nil {
		return err
	}
	configReadback := platformJWTReadbackForConfig(config)
	checks := [...]struct {
		path    string
		profile platformJWTReadback
	}{
		{platformHumanConfigPath, configReadback},
		{"auth/" + platformLoginWorkloadMount + "/config", configReadback},
		{platformWorkloadRolePath, workloadReadback},
	}
	for _, check := range checks {
		data, err := read(ctx, check.path)
		if err != nil {
			return fmt.Errorf("read OpenBao %s: %w", check.path, err)
		}
		if err := check.profile.verify(data); err != nil {
			return fmt.Errorf("verify OpenBao %s: %w", check.path, err)
		}
	}

	data, err := read(ctx, platformHumanRolePath)
	if err == nil {
		return humanReadback.verify(data)
	}
	if !errors.Is(err, errPlatformRoleMissing) {
		return fmt.Errorf("read OpenBao human JWT role: %w", err)
	}
	if data != nil {
		return errors.New("OpenBao human JWT role read returned data together with absence")
	}
	if write == nil {
		return errors.New("absent OpenBao human JWT role requires its installation writer")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	writeErr := write(ctx, platformHumanRolePath, humanRole)
	// Reconcile a successful or uncertain write by reading the same path.
	// The bootstrap writer can create a role once and has no update access.
	data, err = read(ctx, platformHumanRolePath)
	if err == nil {
		err = humanReadback.verify(data)
	}
	if err != nil {
		return fmt.Errorf("could not confirm the activated OpenBao human JWT role: %w", errors.Join(err, writeErr))
	}
	return nil
}

type platformJWTReadback struct {
	required map[string]any
	defaults map[string][]any
}

func platformJWTReadbackForConfig(cfg platformJWTConfig) platformJWTReadback {
	return platformJWTReadback{
		required: map[string]any{
			"bound_issuer": cfg.BoundIssuer, "default_role": cfg.DefaultRole,
			"jwks_ca_pem": cfg.JWKSCAPEM, "jwks_url": cfg.JWKSURL,
			"jwt_supported_algs": []any{cfg.SupportedAlgorithms},
		},
		defaults: map[string][]any{
			"jwt_validation_pubkeys": {nil, []any{}}, "jwks_pairs": {nil, []any{}},
			"oidc_discovery_url": {""}, "oidc_discovery_ca_pem": {""}, "oidc_client_id": {""},
			"oidc_response_mode": {""}, "oidc_response_types": {nil, []any{}}, "provider_config": {nil, map[string]any{}},
			"override_allowed_server_names": {nil, []any{}}, "namespace_in_state": {true},
			// This describes validator construction, while the caller verifies the live JWKS separately.
			"status": {"valid", "invalid"},
		},
	}
}

func platformJWTReadbackForRole(role any) (platformJWTReadback, error) {
	required, err := platformJWTReadbackObject(role)
	if err != nil {
		return platformJWTReadback{}, err
	}
	required["bound_audiences"] = []any{required["bound_audiences"]}
	// OpenBao writes duration strings and returns integer seconds.
	for _, field := range []string{"token_ttl", "token_max_ttl", "token_explicit_max_ttl", "token_period"} {
		text, _ := required[field].(string)
		duration, err := time.ParseDuration(text)
		if err != nil || duration%time.Second != 0 {
			return platformJWTReadback{}, errors.New("invalid expected OpenBao JWT role duration")
		}
		required[field] = json.Number(strconv.FormatInt(int64(duration/time.Second), 10))
	}
	for _, field := range []string{"clock_skew_leeway", "expiration_leeway", "not_before_leeway"} {
		text, _ := required[field].(string)
		seconds, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return platformJWTReadback{}, errors.New("invalid expected OpenBao JWT role leeway")
		}
		required[field] = json.Number(strconv.FormatInt(seconds, 10))
	}
	zero := json.Number("0")
	return platformJWTReadback{
		required: required,
		defaults: map[string][]any{
			"bound_subject": {""}, "claim_mappings": {nil, map[string]any{}}, "oauth2_metadata": {nil, []any{}},
			"allowed_redirect_uris": {nil, []any{}}, "callback_mode": {"client"}, "oidc_scopes": {nil, []any{}},
			"max_age": {zero}, "poll_interval": {zero}, "oidc_disable_confirmation": {false},
			"token_bound_cidrs": {nil, []any{}}, "token_num_uses": {zero}, "token_strictly_bind_ip": {false},
			// Older stored roles can return legacy aliases alongside effective fields.
			"ttl": {required["token_ttl"]}, "max_ttl": {required["token_max_ttl"]}, "period": {zero},
			"policies": {required["token_policies"]}, "bound_cidrs": {nil, []any{}}, "num_uses": {zero},
		},
	}, nil
}

func (p platformJWTReadback) verify(data map[string]any) error {
	observed, err := platformJWTReadbackObject(data)
	if err != nil {
		return err
	}
	for field, expected := range p.required {
		if !reflect.DeepEqual(observed[field], expected) {
			return fmt.Errorf("OpenBao JWT readback differs at %s", field)
		}
	}
	for field, value := range observed {
		if _, required := p.required[field]; required {
			continue
		}
		defaults, known := p.defaults[field]
		if !known {
			return errors.New("unexpected field in OpenBao JWT readback")
		}
		if !slices.ContainsFunc(defaults, func(expected any) bool { return reflect.DeepEqual(value, expected) }) {
			return fmt.Errorf("OpenBao JWT readback differs at %s", field)
		}
	}
	return nil
}

// Use the JSON types available on the wire. This also accepts inputs from
// callers that used the default Go decoder instead of UseNumber.
func platformJWTReadbackObject(value any) (map[string]any, error) {
	wire, err := json.Marshal(value)
	if err != nil {
		return nil, errors.New("could not encode OpenBao JWT profile object")
	}
	object, err := nativecreate.DecodeObject(wire)
	if err != nil {
		return nil, errors.New("invalid OpenBao JWT profile object")
	}
	return object, nil
}
