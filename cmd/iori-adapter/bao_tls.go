// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/kindbaotls"
)

func runOpenBaoTLS(ctx context.Context, args []string, stderr io.Writer) int {
	const usage = "usage: iori-adapter openbao-tls prepare|maintain"
	if len(args) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[1] {
	case "prepare":
		err = kindbaotls.Prepare()
	case "maintain":
		err = maintainOpenBaoTLS(ctx, stderr, os.Getenv("IORI_OPENBAO_NATIVE_AUDIT_PROFILE"))
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func maintainOpenBaoTLS(ctx context.Context, stderr io.Writer, auditProfile string) error {
	if auditProfile == "" {
		return kindbaotls.Maintain(ctx, stderr)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOpenBaoAuditWhenReady(ctx, auditProfile)
	}()
	err := kindbaotls.Maintain(ctx, stderr)
	cancel()
	<-done
	return err
}

func serveOpenBaoAuditWhenReady(ctx context.Context, auditProfile string) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		// The current OpenBao process and the later Iori release publish
		// journal and TLS materials independently of certificate renewal.
		server, release, err := apiconfig.OpenNativeOpenBaoAuditProjection(ctx, auditProfile)
		if err == nil {
			_ = apiserver.ServeOwner(ctx, server, "OpenBao native audit projection")
			_ = release()
		}
		timer.Reset(2 * time.Second)
	}
}
