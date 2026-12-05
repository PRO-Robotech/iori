// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/criguard"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func main() {
	path := flag.String("config", "", "path to the protected runtime guard configuration")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "iori-runtime-guard requires --config")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *path); err != nil {
		fmt.Fprintln(os.Stderr, "iori-runtime-guard:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	server, err := cfg.BirthListener.server(cfg.timeout)
	if err != nil {
		return err
	}
	policy, err := cfg.Kubernetes.policy(ctx, cfg.Runtime.NodeName, cfg.NodeUID, cfg.timeout)
	if err != nil {
		return err
	}
	runtime := kubeobserve.RuntimeConfig{Socket: cfg.Runtime.Socket, NodeName: cfg.Runtime.NodeName,
		PeerUID: *cfg.Runtime.PeerUID, Timeout: cfg.timeout}
	identity, cancel := context.WithTimeout(ctx, cfg.timeout)
	runtime.Incarnation, err = kubeobserve.RuntimeIncarnation(identity, runtime)
	cancel()
	if err != nil {
		return errors.New("could not verify the guarded runtime incarnation")
	}
	epoch, err := uuid.NewRandom()
	if err != nil {
		return errors.New("could not allocate a runtime epoch")
	}
	scope := kubeobserve.ManifestBirthScope{InstallationID: cfg.InstallationID, ClusterID: cfg.ClusterID,
		NodeUID: cfg.NodeUID, RuntimeEpoch: epoch.String(), RuntimeIncarnation: runtime.Incarnation}

	var listen net.ListenConfig
	readback, err := listen.Listen(ctx, "tcp", server.Addr)
	if err != nil {
		return errors.New("could not bind the runtime journal readback listener")
	}
	defer readback.Close()
	frontend, err := criguard.ListenUnix(cfg.Frontend.Socket, *cfg.Frontend.ClientUID)
	if err != nil {
		return fmt.Errorf("could not bind the kubelet CRI listener: %w", err)
	}
	defer frontend.Close()
	guard, err := criguard.New(ctx, criguard.Config{Runtime: runtime, Scope: scope, JournalDirectory: cfg.JournalDirectory,
		PodPolicy: policy, MutationTimeout: cfg.mutationTimeout})
	if err != nil {
		return fmt.Errorf("could not open the guarded runtime: %w", err)
	}
	defer guard.Close()
	historyScope, history := guard.History()
	if historyScope != scope {
		return errors.New("runtime journal scope does not match the installed runtime")
	}
	server.Handler, err = kubeobserve.NewManifestBirthHandler(historyScope, cfg.BirthListener.CallerURI, cfg.timeout, history)
	if err != nil {
		return fmt.Errorf("could not configure runtime journal readback: %w", err)
	}
	if err := publishScope(ctx, cfg.ScopeFile, historyScope); err != nil {
		return err
	}
	return serve(ctx, guard, frontend, server, readback)
}

func publishScope(ctx context.Context, path string, scope kubeobserve.ManifestBirthScope) error {
	raw, err := json.Marshal(scope)
	if err != nil || ctx.Err() != nil || trustedfile.WritePrivate(path, append(raw, '\n')) != nil {
		return errors.New("could not publish the protected runtime journal scope")
	}
	return nil
}

func serve(ctx context.Context, guard *criguard.Guard, frontend net.Listener, server *http.Server, readback net.Listener) error {
	group, lifecycle := errgroup.WithContext(ctx)
	server.BaseContext = func(net.Listener) context.Context { return lifecycle }
	group.Go(func() error {
		err := guard.Serve(frontend)
		if lifecycle.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("guarded CRI listener stopped: %w", err)
		}
		return errors.New("guarded CRI listener stopped")
	})
	group.Go(func() error {
		_ = server.ServeTLS(readback, "", "")
		if lifecycle.Err() != nil {
			return nil
		}
		return errors.New("runtime journal readback listener stopped")
	})
	group.Go(func() error {
		<-lifecycle.Done()
		_ = frontend.Close()
		_ = readback.Close()
		_ = server.Close()
		return guard.Close()
	})
	return group.Wait()
}
