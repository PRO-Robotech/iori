// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// VaultCredentialBinder authenticates a second, dedicated Vault-audience
// credential and returns its request-bound capability.
type VaultCredentialBinder interface {
	BindCredential(context.Context, access.Actor, string) (context.Context, context.CancelFunc, error)
}

func (e *edge) attachVaultCredential(ctx context.Context, actor access.Actor, r *http.Request, rpc string) (context.Context, context.CancelFunc, error) {
	if e.vaultCredentials == nil {
		return ctx, nil, nil
	}
	var required bool
	switch rpc {
	case ioriv1.SecretService_Create_FullMethodName, ioriv1.SecretService_Update_FullMethodName,
		ioriv1.SecretService_Delete_FullMethodName, ioriv1.SecretService_ReadValue_FullMethodName,
		ioriv1.ConfigService_Create_FullMethodName, ioriv1.ConfigService_Update_FullMethodName,
		ioriv1.ConfigService_Delete_FullMethodName:
		required = true
	case ioriv1.ConfigService_Get_FullMethodName:
		if r.URL.RawQuery != "includeValues=true" {
			return ctx, nil, nil
		}
		required = true
	case ioriv1.EnvironmentService_ValidateSpec_FullMethodName, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName:
		// These calls only need a Vault token when inspecting a KV reference.
		// The executor rejects a reference inspection without the capability.
	default:
		return ctx, nil, nil
	}
	values := r.Header.Values(wirejson.VaultAuthorizationHeader)
	if len(values) == 0 && !required {
		return ctx, nil, nil
	}
	bearer, ok := bearerHeader(values)
	if !ok {
		return nil, nil, apierror.Authentication()
	}
	bound, finish, err := e.vaultCredentials.BindCredential(ctx, actor, bearer)
	if err != nil && finish != nil {
		finish()
	}
	switch {
	case errors.Is(err, access.ErrUnauthenticated):
		return nil, nil, apierror.Authentication()
	case err != nil:
		return nil, nil, apierror.DependencyFor(apierror.SourceKaname, err)
	case bound == nil || finish == nil:
		if finish != nil {
			finish()
		}
		return nil, nil, apierror.Dependency()
	default:
		return bound, finish, nil
	}
}

func bearerHeader(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	scheme, bearer, found := strings.Cut(values[0], " ")
	return bearer, found && strings.EqualFold(scheme, "Bearer") && bearer != "" && !strings.ContainsAny(bearer, " \t\r\n,")
}
