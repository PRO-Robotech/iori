// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadeffectapi

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// BindOwner opens the effects and renderer for the installed native slot.
type BindOwner func(context.Context, workloadfence.Pair) (Owner, Previewer, func(), error)

// LocalControl is an in-process transport with an exact installed scope. Only
// a scoped read-slot can initialize the authority. It has no HTTP listener.
type LocalControl struct {
	mu      sync.Mutex
	handler *handler
	bind    BindOwner
	release func()
	closed  bool
}

func NewLocal(config Config, key workloadfence.Key, bind BindOwner) (*LocalControl, error) {
	if config.PeerURI != "" || bind == nil || config.LocalPlanTimeout < 0 || config.LocalPlanTimeout > 30*time.Second {
		return nil, workloadfence.ErrInvalid
	}
	h, err := newHandler(config, key)
	if err != nil {
		return nil, err
	}
	return &LocalControl{handler: h, bind: bind}, nil
}

func (c Config) localTimeout(action string) time.Duration {
	switch action {
	case "preview", "execute":
		return max(c.Timeout, c.LocalPlanTimeout)
	default:
		return c.Timeout
	}
}

func (l *LocalControl) PostStatus(ctx context.Context, raw []byte) ([]byte, int, error) {
	if len(raw) > maxBodyBytes {
		return nil, 0, workloadfence.ErrInvalid
	}
	h := l.handler
	body, err := ownercontrol.Unwrap(raw, h.scope)
	if err != nil {
		return nil, 0, err
	}
	request, err := decodeRequest(body)
	if err != nil {
		return nil, 0, err
	}
	if request.componentID != "" && request.componentID != h.config.ComponentID {
		return nil, 0, workloadfence.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, h.config.localTimeout(request.action))
	defer cancel()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, 0, workloadfence.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if h.owner == nil {
		if request.action != "read-slot" {
			return nil, 0, workloadfence.ErrUnavailable
		}
		owner, renderer, release, err := l.bind(ctx, request.pair.domain())
		if err != nil {
			return nil, 0, err
		}
		if nilPort(owner) || nilPort(renderer) || owner.Key() != h.key || release == nil || ctx.Err() != nil {
			if release != nil {
				release()
			}
			return nil, 0, workloadfence.ErrUnavailable
		}
		h.owner, h.renderer, l.release = owner, renderer, release
	}
	reply, err := h.dispatch(ctx, request)
	if err != nil {
		return nil, 0, err
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	encoded, err := ownercontrol.Wrap(h.scope, reply)
	if err != nil {
		return nil, 0, err
	}
	return encoded, http.StatusOK, nil
}

func (l *LocalControl) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.release != nil {
		l.release()
		l.release = nil
	}
}
