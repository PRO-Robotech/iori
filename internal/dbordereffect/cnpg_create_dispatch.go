// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// BindCNPGServerOnlyAdmission connects the writer and validating webhook in
// the same native owner process. Bind before opening either component. The
// resulting listener must use server TLS and the dedicated writer must use a
// projected Pod credential. Neither a recovered reservation nor a webhook
// request can arm this process-local gate.
func BindCNPGServerOnlyAdmission(writer *CNPGCreateClientConfig, admission *Config) error {
	if writer == nil || admission == nil || writer.Namespace != admission.Namespace ||
		writer.Writer != admission.Writer || writer.dispatches != nil || admission.dispatches != nil {
		return dborderowner.ErrInvalid
	}
	gate := &cnpgCreateDispatches{active: make(map[string]*cnpgCreateDispatch)}
	writer.dispatches, admission.dispatches = gate, gate
	return nil
}

type cnpgCreateDispatches struct {
	mu     sync.Mutex
	active map[string]*cnpgCreateDispatch
}

type cnpgCreateDispatch struct {
	ctx      context.Context
	deadline time.Time
	target   CreateTarget
	intent   dborderowner.EffectIntent
	actor    kubeobserve.PreparedWorkloadCreateActor
	claimUID string
}

func (d *cnpgCreateDispatch) live() bool {
	return d.ctx.Err() == nil && time.Now().Before(d.deadline)
}

// cnpgDispatchCredential reads claims only from the exact local credential
// about to be sent to the pinned API server. Kubernetes verifies its signature
// and authenticates the actor. The forwarded JTI is compared to this value.
func cnpgDispatchCredential(token string, writer WriterIdentity) (kubeobserve.PreparedWorkloadCreateActor, time.Time, error) {
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	if err != nil || actor.Username != writer.Username || actor.UID != writer.UID || actor.CredentialID == "" {
		return actor, time.Time{}, dborderowner.ErrDenied
	}
	_, tail, _ := strings.Cut(token, ".")
	payload, _, _ := strings.Cut(tail, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	if err != nil {
		return actor, time.Time{}, dborderowner.ErrDenied
	}
	exp, ok := jsonObject(raw)["exp"].(json.Number)
	seconds, err := exp.Int64()
	expires := time.Unix(seconds, 0)
	if !ok || err != nil || !time.Now().Before(expires) {
		return actor, time.Time{}, dborderowner.ErrDenied
	}
	return actor, expires, nil
}

// arm is reachable only after the writer's WAL reservation and final guard
// check have succeeded. attemptID is a fresh random UUID sent only in the
// exact CREATE options over the pinned, authenticated API-server connection.
func (g *cnpgCreateDispatches) arm(ctx context.Context, target CreateTarget, intent dborderowner.EffectIntent,
	attemptID string, actor kubeobserve.PreparedWorkloadCreateActor,
) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	deadline, bounded := ctx.Deadline()
	dispatch := &cnpgCreateDispatch{ctx: ctx, deadline: deadline, target: target, intent: intent, actor: actor}
	if g.active[attemptID] != nil || !bounded || !dispatch.live() {
		return nil, dborderowner.ErrDenied
	}
	g.active[attemptID] = dispatch
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.active[attemptID] == dispatch {
			delete(g.active, attemptID)
		}
	}, nil
}

func (g *cnpgCreateDispatches) match(target CreateTarget, body, attemptID string, user map[string]any) *cnpgCreateDispatch {
	g.mu.Lock()
	defer g.mu.Unlock()
	dispatch := g.active[attemptID]
	if dispatch == nil || dispatch.claimUID != "" || !dispatch.live() || dispatch.target != target ||
		dispatch.intent.PlanDigest != body || !matchesCNPGDispatchActor(user, dispatch.actor) {
		return nil
	}
	return dispatch
}

func matchesCNPGDispatchActor(user map[string]any, actor kubeobserve.PreparedWorkloadCreateActor) bool {
	groups, _ := user["groups"].([]any)
	expected := []any{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + actor.Namespace}
	if len(groups) != len(expected) || user["username"] != actor.Username || user["uid"] != actor.UID {
		return false
	}
	for _, group := range expected {
		if !slices.Contains(groups, group) {
			return false
		}
	}
	extra, _ := user["extra"].(map[string]any)
	for key, value := range map[string]string{
		"authentication.kubernetes.io/pod-name":      actor.PodName,
		"authentication.kubernetes.io/pod-uid":       actor.PodUID,
		"authentication.kubernetes.io/credential-id": actor.CredentialID,
	} {
		values, _ := extra[key].([]any)
		if len(values) != 1 || values[0] != value {
			return false
		}
	}
	return true
}

// claim is the only transition that spends an active exchange. Fresh namespace
// and plan checks precede it. The journal still checks the exact reservation
// under lock before recording the signed validation exchange.
func (g *cnpgCreateDispatches) claim(ctx context.Context, dispatch *cnpgCreateDispatch, request dborderowner.EffectRequest) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if dispatch != g.active[request.CNPGAttemptID] || dispatch.claimUID != "" || !dispatch.live() ||
		ctx.Err() != nil || dispatch.intent != request.Intent {
		return false
	}
	dispatch.claimUID = request.RequestID
	return true
}
