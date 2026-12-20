// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
)

func startBaoCNPGWriterFence(ctx context.Context, origin string) (<-chan error, func()) {
	profile := os.Getenv("IORI_CNPG_WRITER_FENCE_PROFILE")
	if profile == "" {
		return nil, func() {}
	}
	const database = "/var/run/iori/database-v2/"
	const kubernetes = "/var/run/iori/kind-identity/kubernetes/"
	const fence = "/var/run/iori/cnpg-writer-fence/"
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	status := make(chan error, 1)
	go func() {
		defer close(done)
		status <- apiconfig.RunCNPGKindWriterFenceAuthority(ctx, profile, origin, apiconfig.ControllerListener{
			Address: ":20447", CertificateFile: database + "server.crt", KeyFile: database + "server.key",
			ClientCAFile: database + "proxy-client-ca.crt",
		}, kubernetes+"token", kubernetes+"ca.crt", fence+"webhook-ca.crt", fence+"operator-fence.key")
	}()
	return status, func() {
		cancel()
		<-done
	}
}
