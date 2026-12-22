// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package access

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// CatalogAuthority admits only direct interactive credentials for the native
// Kaname REST audience. The edge may ask about the authenticated user alone.
// Its extra IAM questions are deliberately unavailable on the Iori API channel.
type CatalogAuthority struct{ authority *Kaname }

func NewCatalogAuthority(cfg KanameConfig) (*CatalogAuthority, error) {
	if cfg.Issuer != cfg.Audience || cfg.PortalClientID == "" || len(cfg.ServiceAccountClients) != 0 || cfg.VaultExchange != nil {
		return nil, errors.New("catalog admission requires the native interactive audience")
	}
	cfg.RequireDirectAudience = true
	k, err := NewKaname(cfg)
	if err != nil {
		return nil, err
	}
	return &CatalogAuthority{authority: k}, nil
}

func (c *CatalogAuthority) Close() error { return c.authority.Close() }
func (c *CatalogAuthority) Authenticate(ctx context.Context, bearer string) (Actor, error) {
	return c.authority.Authenticate(ctx, bearer)
}
func (c *CatalogAuthority) Check(ctx context.Context, actor Actor, object, relation string) (bool, error) {
	if !catalogQuestion(object, relation) {
		return false, fmt.Errorf("%w: invalid native catalog permission question", ErrUnavailable)
	}
	return c.authority.askIAM(ctx, actor, actor.SubjectID, object, relation, nil)
}

func catalogQuestion(object, relation string) bool {
	kind, id, ok := strings.Cut(object, ":")
	if !ok || !canonicalID.MatchString(id) {
		return false
	}
	switch kind {
	case "account":
		return relation == "viewer" || relation == "editor" || relation == "service_account_creator"
	case "iam_service_account":
		return relation == "v_get" || relation == "v_list" || relation == "v_update"
	case "iam_access_binding":
		return relation == "v_get"
	case "project":
		return relation == "admin"
	}
	return false
}
