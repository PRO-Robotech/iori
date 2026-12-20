// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
)

// LocalControl is the Job owner channel in the native Iori controller. It uses
// the same scoped envelope and current authority as the dedicated HTTP owner.
type LocalControl struct{ handler *handler }

func NewLocalControl(config Config, owner Owner) (*LocalControl, error) {
	if config.PeerURI != "" {
		return nil, jobledger.ErrInvalid
	}
	handler, err := buildHandler(config, owner)
	if err != nil {
		return nil, err
	}
	return &LocalControl{handler: handler}, nil
}

// WithStartDeadline bounds the exact Start of a local Job session. All read,
// settlement and fence actions retain their original authorization.
func (l *LocalControl) WithStartDeadline(deadline func(jobledger.Gate, jobledger.Key, string) (time.Time, error)) (*LocalControl, error) {
	if l == nil || l.handler == nil || deadline == nil {
		return nil, jobledger.ErrInvalid
	}
	configured := *l.handler
	configured.startDeadline = deadline
	return &LocalControl{handler: &configured}, nil
}

func (l *LocalControl) PostStatus(ctx context.Context, raw []byte) ([]byte, int, error) {
	if l == nil || l.handler == nil || ctx == nil || ctx.Err() != nil {
		return nil, 0, jobledger.ErrUnavailable
	}
	if len(raw) > maxBodyBytes {
		return nil, 0, jobledger.ErrInvalid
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
	ctx, cancel := context.WithTimeout(ctx, h.config.Timeout)
	defer cancel()
	reply, err := h.dispatch(ctx, request)
	if err != nil {
		return nil, 0, err
	}
	if ctx.Err() != nil {
		return nil, 0, jobledger.ErrUnavailable
	}
	encoded, err := ownercontrol.Wrap(h.scope, reply)
	if err != nil {
		return nil, 0, err
	}
	return encoded, http.StatusOK, nil
}
