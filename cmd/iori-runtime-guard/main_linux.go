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
	"github.com/PRO-Robotech/iori/internal/workloadexec"
)

func main() {
	path := flag.String("config", "", "path to the protected runtime guard configuration")
	hook := flag.Bool("exec-hook", false, "enroll the exact runtime init task from OCI state on stdin")
	socket := flag.String("exec-socket", "", "private node exec observation socket for the OCI hook")
	bundleRoot := flag.String("exec-bundle-root", "", "absolute private containerd task bundle root for the OCI hook")
	flag.Parse()
	if flag.NArg() != 0 || (*hook && (*path != "" || !validPath(*socket) || !validPath(*bundleRoot))) ||
		(!*hook && (*path == "" || *socket != "" || *bundleRoot != "")) {
		fmt.Fprintln(os.Stderr, "iori-runtime-guard requires --config or --exec-hook with --exec-socket and --exec-bundle-root")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	if *hook {
		err = workloadexec.Register(ctx, *socket, *bundleRoot, os.Stdin)
	} else {
		err = run(ctx, *path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "iori-runtime-guard:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	var terminalReaderURI, terminalJobRuntimeClass string
	if exec := cfg.ExecObservation; exec != nil && exec.TerminalReaderURI != "" {
		terminalReaderURI, terminalJobRuntimeClass = exec.TerminalReaderURI, exec.RuntimeClass
	}
	server, err := cfg.BirthListener.server(cfg.timeout, terminalReaderURI)
	if err != nil {
		return err
	}
	policy, err := cfg.Kubernetes.policy(ctx, cfg.Runtime.NodeName, cfg.NodeUID, terminalJobRuntimeClass, cfg.timeout)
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
	var jobPodCgroup *criguard.JobPodCgroupConfig
	if profile := cfg.JobPodCgroup; profile != nil {
		if err := checkJobPodCgroupReadiness(ctx, runtime, *profile); err != nil {
			return err
		}
		jobPodCgroup = &criguard.JobPodCgroupConfig{Driver: profile.Driver, RuntimeHandler: profile.RuntimeHandler}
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
	guardConfig := criguard.Config{Runtime: runtime, Scope: scope, JournalDirectory: cfg.JournalDirectory,
		PodPolicy: policy, MutationTimeout: cfg.mutationTimeout, JobPodCgroup: jobPodCgroup}
	if cfg.ExecObservation != nil {
		guardConfig.ExecRuntimeClass = cfg.ExecObservation.RuntimeClass
	}
	guard, err := criguard.New(ctx, guardConfig)
	if err != nil {
		return fmt.Errorf("could not open the guarded runtime: %w", err)
	}
	defer guard.Close()
	historyScope, history := guard.History()
	if historyScope != scope {
		return errors.New("runtime journal scope does not match the installed runtime")
	}
	birthReadback, err := kubeobserve.NewManifestBirthHandler(historyScope, cfg.BirthListener.CallerURI, cfg.timeout, history)
	if err != nil {
		return fmt.Errorf("could not configure runtime journal readback: %w", err)
	}
	server.Handler = birthReadback
	var observer *workloadexec.Observer
	if exec := cfg.ExecObservation; exec != nil {
		var terminal workloadexec.TerminalJournal
		if terminalReaderURI != "" {
			terminal = guard
		}
		observer, err = workloadexec.Open(ctx, exec.observerConfig(), guard.AuthorizeObservedExecStart, terminal)
		if err != nil {
			return fmt.Errorf("could not open the node exec observation: %w", err)
		}
		defer observer.Close()
		execReadback, err := kubeobserve.NewContainerExecHandler(scope, cfg.BirthListener.CallerURI, cfg.timeout,
			guardedExecHistory{guard: guard, observation: observer})
		if err != nil {
			return fmt.Errorf("could not configure container exec readback: %w", err)
		}
		terminalReadback := http.NotFoundHandler()
		if terminalReaderURI != "" {
			terminalReadback, err = kubeobserve.NewTerminalContainerExecHandler(scope, terminalReaderURI, cfg.timeout, observer)
			if err != nil {
				return fmt.Errorf("could not configure terminal container exec readback: %w", err)
			}
		}
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.EscapedPath() {
			case kubeobserve.ContainerExecPath:
				execReadback.ServeHTTP(w, r)
			case kubeobserve.TerminalContainerExecPath:
				terminalReadback.ServeHTTP(w, r)
			default:
				birthReadback.ServeHTTP(w, r)
			}
		})
	}
	if err := publishScope(ctx, cfg.ScopeFile, historyScope); err != nil {
		return err
	}
	return serve(ctx, guard, frontend, server, readback, observer)
}

type guardedExecHistory struct {
	guard       *criguard.Guard
	observation kubeobserve.ContainerExecHistory
}

func (g guardedExecHistory) ReadContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.ContainerExec, error) {
	return g.guard.ReadContainerExec(ctx, key, g.observation)
}

func publishScope(ctx context.Context, path string, scope kubeobserve.ManifestBirthScope) error {
	raw, err := json.Marshal(scope)
	if err != nil || ctx.Err() != nil || trustedfile.WritePrivate(path, append(raw, '\n')) != nil {
		return errors.New("could not publish the protected runtime journal scope")
	}
	return nil
}

func serve(ctx context.Context, guard *criguard.Guard, frontend net.Listener, server *http.Server, readback net.Listener, observer *workloadexec.Observer) error {
	group, lifecycle := errgroup.WithContext(ctx)
	server.BaseContext = func(net.Listener) context.Context { return lifecycle }
	if observer != nil {
		group.Go(func() error {
			err := observer.Serve(lifecycle)
			if lifecycle.Err() != nil {
				return nil
			}
			if err != nil {
				return fmt.Errorf("node exec observation stopped: %w", err)
			}
			return errors.New("node exec observation stopped")
		})
	}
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
