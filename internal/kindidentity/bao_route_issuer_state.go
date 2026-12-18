// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

var errRouteIssuerState = errors.New("managed HTTPS issuer receipt is unavailable")

type routeIssuerState struct {
	path, binding, namespaceUID string
	receipt                     routeIssuerReceipt
	release                     func()
}

type routeIssuerReceipt struct {
	Binding   string                      `json:"binding"`
	Claims    map[string]routeIssuerClaim `json:"claims"`
	Authority routeIssuerAuthority        `json:"authority,omitzero"`
	Retiring  bool                        `json:"retiring,omitempty"`
	Retired   bool                        `json:"retired,omitempty"`
}

type routeIssuerClaim struct {
	Attempt string `json:"attempt"`
	UID     string `json:"uid,omitempty"`
}

func (o *ManagedHTTPSIssuerOwner) openRouteIssuerState(plan kubeobserve.ManagedHTTPSIssuerPlan) (*routeIssuerState, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, errRouteIssuerState
	}
	base := plan.Namespace + "-" + plan.ServiceAccount
	release, err := lockManagedHTTPSIssuerState(o.directory, base+".lock")
	if err != nil {
		return nil, err
	}
	caDigest := sha256.Sum256(o.vaultCA)
	rootDigest := sha256.Sum256(o.signingRoot.Raw)
	raw = append(raw, caDigest[:]...)
	raw = append(raw, rootDigest[:]...)
	digest := sha256.Sum256(raw)
	s := &routeIssuerState{path: filepath.Join(o.directory, base+".json"), binding: hex.EncodeToString(digest[:]),
		namespaceUID: plan.Deployment.NamespaceUID, release: release}
	if err := s.load(); err != nil {
		release()
		return nil, err
	}
	return s, nil
}

func (s *routeIssuerState) load() error {
	if _, err := os.Lstat(s.path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errRouteIssuerState
	}
	const limit = 4 << 10
	raw, err := trustedfile.Read(s.path, limit, true)
	if err != nil || json.Unmarshal(raw, &s.receipt) != nil || !s.receipt.valid() {
		return errRouteIssuerState
	}
	canonical, err := json.Marshal(s.receipt)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errRouteIssuerState
	}
	return nil
}

func (r routeIssuerReceipt) valid() bool {
	digest, err := hex.DecodeString(r.Binding)
	if err != nil || len(digest) != sha256.Size || r.Claims == nil || len(r.Claims) > 4 ||
		(r.Retired && !r.Retiring) || (r.Authority != (routeIssuerAuthority{}) && !r.Authority.valid()) {
		return false
	}
	for kind, claim := range r.Claims {
		if !jwsv1.ValidJTI(claim.Attempt) || (claim.UID != "" && !entityID.MatchString(claim.UID)) {
			return false
		}
		switch kind {
		case "ServiceAccount", "Role", "RoleBinding", "Issuer":
		default:
			return false
		}
	}
	return true
}

func (s *routeIssuerState) bind(ctx context.Context, api kubernetesAPI, objects []routeIssuerObject) error {
	if s.receipt.Binding == s.binding && !s.receipt.Retired {
		if s.receipt.Retiring {
			return errors.New("managed HTTPS issuer retirement is still in progress")
		}
		return nil
	}
	if s.receipt.Binding != "" {
		// A replacement workload can reuse the deterministic name only after
		// garbage collection removes every old object. Pending lost writes
		// remain fenced by their unique attempt and Deployment owner UID.
		for _, object := range objects {
			var raw json.RawMessage
			if err := api.get(ctx, object.path(), &raw); !errors.Is(err, errKubernetesNotFound) {
				return errors.New("previous managed HTTPS issuer lifetime has not retired")
			}
		}
	}
	s.receipt = routeIssuerReceipt{Binding: s.binding, Claims: make(map[string]routeIssuerClaim)}
	return ctx.Err()
}

func (s *routeIssuerState) setAuthority(authority routeIssuerAuthority) error {
	if !authority.valid() {
		return errRouteIssuerState
	}
	if s.receipt.Authority == authority {
		return nil
	}
	if s.receipt.Authority != (routeIssuerAuthority{}) {
		return errors.New("managed HTTPS signing authority differs from its receipt")
	}
	s.receipt.Authority = authority
	return s.save()
}

func (s *routeIssuerState) reserve(kind string) (routeIssuerClaim, error) {
	if previous := s.receipt.Claims[kind]; previous.Attempt != "" {
		return previous, nil
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return routeIssuerClaim{}, errRouteIssuerState
	}
	claim := routeIssuerClaim{Attempt: id.String()}
	s.receipt.Claims[kind] = claim
	return claim, s.save()
}

func (s *routeIssuerState) save() error {
	if !s.receipt.valid() {
		return errRouteIssuerState
	}
	data, err := json.Marshal(s.receipt)
	if err != nil || trustedfile.WritePrivate(s.path, data) != nil {
		return errRouteIssuerState
	}
	return nil
}
