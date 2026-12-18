//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "github.com/PRO-Robotech/iori/internal/trustedfile"

func readProjected(string, int, bool) ([]byte, error) {
	return nil, trustedfile.ErrUnsafe
}

func readProjectedKubernetesToken(string, int) ([]byte, error) { return nil, trustedfile.ErrUnsafe }

func readProjectedKeyPair(string, string) ([]byte, []byte, error) {
	return nil, nil, trustedfile.ErrUnsafe
}
