// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const AssignController Kind = "assign-controller"

type AssignmentReceipt struct {
	Target     Target `json:"target"`
	Generation int64  `json:"generation"`
}

func CreateAssignment(ctx context.Context, path, origin string, actor Actor, write ioriclient.AssignmentWrite) (*Journal, error) {
	canonicalOrigin, err := ioriclient.NormalizeOrigin(origin)
	if err != nil {
		return nil, ErrInvalidRecord
	}
	key, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrStorage
	}
	input := write.Input()
	return Create(ctx, path, Intent{
		Version: formatVersion, EncodingVersion: EncodingVersion, Kind: AssignController,
		Origin: canonicalOrigin, Actor: actor, Method: http.MethodPost, Path: write.Path(),
		IdempotencyKey: key.String(), BodySHA256: fingerprint(write.Body()), Assignment: &input,
	})
}

func (i Intent) AssignmentRequest() (ioriclient.AssignmentWrite, error) {
	if i.Kind != AssignController || i.Assignment == nil {
		return ioriclient.AssignmentWrite{}, ErrInvalidRecord
	}
	write, err := ioriclient.PrepareAssignment(*i.Assignment)
	if err != nil {
		return ioriclient.AssignmentWrite{}, ErrInvalidRecord
	}
	if write.Path() != i.Path || fingerprint(write.Body()) != i.BodySHA256 {
		return ioriclient.AssignmentWrite{}, ErrBodyMismatch
	}
	return write, nil
}
