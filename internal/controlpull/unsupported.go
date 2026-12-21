//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controlpull

import "context"

type Queue struct{}

func Listen(context.Context, string) (*Queue, error) { return nil, ErrUnsupported }

func ListenNode(context.Context, string, uint32, uint32) (*Queue, error) { return nil, ErrUnsupported }

func (*Queue) Close() error { return ErrUnsupported }

func (*Queue) Exchange(context.Context, []byte, Confirm) ([]byte, error) { return nil, ErrUnsupported }

func Run(context.Context, string, int, Handler) error { return ErrUnsupported }

func RunNode(context.Context, string, uint32, uint32, int, Handler) error { return ErrUnsupported }
