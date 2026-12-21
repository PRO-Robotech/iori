// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	localKindWALObserverMount = "/var/run/iori/wal-owner"
	localKindWALObserverPath  = localKindWALObserverMount + "/observer.json"
	localKindWALSocket        = "/run/iori/wal-control/api/controller.sock"
	localKindWALReadiness     = ":18086"
)

type localKindWALObserver struct {
	Version          int                       `json:"version"`
	InstallationID   string                    `json:"installationId"`
	Profile          walauthority.Profile      `json:"profile"`
	Timeout          Duration                  `json:"timeout"`
	Postgres         *walOwnerPostgres         `json:"postgres"`
	Kubernetes       *walOwnerKubernetes       `json:"kubernetes"`
	KindInstallation *walOwnerKindInstallation `json:"kindInstallation,omitempty"`
}

// RunLocalKindWALController confirms genesis and runs the observation worker
// for a Kind installation whose WAL API serves in another container of the Pod.
func RunLocalKindWALController(ctx context.Context, clients bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	genesis, err := readGenesisJSON[genesisConfig](kindWALControllerConfig)
	if err != nil || genesis.AssignmentController || !genesis.installedWALObservationPaths() {
		return errors.New("invalid local Kind WAL genesis configuration")
	}
	profile, err := loadLocalKindWALObserver(localKindWALObserverPath, genesis)
	if err != nil {
		return err
	}
	var workload localWorkloadProfile
	if genesis.LocalWorkload {
		workload, err = readGenesisJSON[localWorkloadProfile](localKindWALObserverMount + "/workload.json")
		if err != nil || !workload.valid(genesis) {
			return errors.New("invalid local Kind workload controller configuration")
		}
	}
	return runKindWALController(ctx, genesis, clients, func(live context.Context, pinned genesisIntake) error {
		backend, err := profile.bind(genesis, pinned)
		if err != nil {
			return err
		}
		if !genesis.LocalWorkload {
			return backend.runLocalWALObservations(live)
		}
		group, workers := errgroup.WithContext(live)
		group.Go(func() error { return backend.runLocalWALObservations(workers) })
		group.Go(func() error { return workload.run(workers, genesis) })
		if review := workload.TokenReview; review != nil {
			group.Go(func() error { return review.run(workers, genesis) })
		}
		return group.Wait()
	})
}

func loadLocalKindWALObserver(path string, genesis genesisConfig) (localKindWALObserver, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return localKindWALObserver{}, errors.New("could not read trusted local Kind WAL observer configuration")
	}
	defer clear(raw)
	var profile localKindWALObserver
	if err := decodeStrictJSON(raw, &profile, "local Kind WAL observer configuration"); err != nil {
		return localKindWALObserver{}, err
	}
	return profile, profile.validate(genesis)
}

func (p localKindWALObserver) validate(genesis genesisConfig) error {
	if p.Version != 1 || p.Profile != walauthority.ProfileKindSingleNode || p.Timeout.Value() <= 0 ||
		p.Timeout.Value() > walObservationTimeout || p.Postgres == nil || p.Kubernetes == nil ||
		genesis.AssignmentController || !genesis.OwnerWorkload.Valid() || p.InstallationID != genesis.InstallationID ||
		p.Kubernetes.Origin != genesis.Origin || p.Kubernetes.Namespace != genesis.Namespace || p.Kubernetes.Name != genesis.Admission {
		return errors.New("local Kind WAL observer does not match the genesis configuration")
	}
	const dir = localKindWALObserverMount + "/"
	if p.Kubernetes.CAFile != dir+"kube-ca.crt" || p.Kubernetes.TokenFile != dir+"token" ||
		p.Postgres.CNPGServerCertificateFile != dir+"postgres-server.crt" ||
		p.Postgres.CNPGReplicationCertificateFile != dir+"postgres-replication.crt" || len(p.Postgres.Peers) != 2 {
		return errors.New("local Kind WAL observer requires the installed observation material")
	}
	primary, standby := "primary", "standby"
	if genesis.TemplateIdentity != "" {
		placement := p.KindInstallation
		if placement == nil || placement.TemplateIdentity != genesis.TemplateIdentity || placement.Cluster != genesis.Cluster ||
			placement.NodeName != genesis.NodeName || p.Kubernetes.UID != "" || p.Postgres.CNPG != nil || p.Postgres.KindPlacement != nil {
			return errors.New("local Kind WAL observer does not match the unified installation")
		}
	} else {
		topology, placement := p.Postgres.CNPG, p.Postgres.KindPlacement
		if p.KindInstallation != nil || p.Kubernetes.UID == "" || topology == nil || !topology.Valid() ||
			topology.Namespace != genesis.Namespace || topology.ClusterName != genesis.Cluster ||
			topology.Primary.PodName != genesis.Cluster+"-1" || topology.Standby.PodName != genesis.Cluster+"-2" ||
			placement == nil || !placement.Valid() || placement.NodeName != genesis.NodeName {
			return errors.New("local Kind WAL observer does not match the staged installation")
		}
		primary, standby = string(topology.Primary.PeerIdentity), string(topology.Standby.PeerIdentity)
	}
	if p.Postgres.Peers[primary] != (walPeer{DSNFile: dir + "primary.dsn", CAFile: dir + "postgres-ca.crt"}) ||
		p.Postgres.Peers[standby] != (walPeer{DSNFile: dir + "standby.dsn", CAFile: dir + "postgres-ca.crt"}) {
		return errors.New("local Kind WAL observer requires the installed primary and standby observation identities")
	}
	return nil
}

func (p localKindWALObserver) bind(genesis genesisConfig, pinned genesisIntake) (walOwnerConfiguration, error) {
	if _, err := genesis.validateIntake(pinned); err != nil || p.KindInstallation == nil && p.Kubernetes.UID != pinned.AdmissionUID {
		return walOwnerConfiguration{}, errors.New("local Kind WAL observer does not match the confirmed installation intake")
	}
	return walOwnerConfiguration{
		InstallationID: p.InstallationID, Profile: p.Profile, Timeout: p.Timeout, Postgres: p.Postgres,
		Kubernetes: p.Kubernetes, KindInstallation: p.KindInstallation, expectedIntake: &pinned,
	}, nil
}

func (c walOwnerConfiguration) runLocalWALObservations(ctx context.Context) (result error) {
	observe, release, err := walauthority.NewKindObservationController(ctx, c.InstallationID, c.Timeout.Value(), c.backendOpener(ctx))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, release()) }()
	var listen net.ListenConfig
	readiness, err := listen.Listen(ctx, "tcp", localKindWALReadiness)
	if err != nil {
		return fmt.Errorf("listen for local Kind WAL controller readiness: %w", err)
	}
	return runLocalWALObservationWorker(ctx, localKindWALSocket, readiness, observe)
}

func runLocalWALObservationWorker(ctx context.Context, socket string, readiness net.Listener, observe func(context.Context, []byte) ([]byte, error)) error {
	group, live := errgroup.WithContext(ctx)
	stop := context.AfterFunc(live, func() { _ = readiness.Close() })
	defer stop()
	group.Go(func() error {
		for {
			conn, err := readiness.Accept()
			if err != nil {
				if live.Err() != nil {
					return nil
				}
				return err
			}
			_ = conn.Close()
		}
	})
	group.Go(func() error {
		return controlpull.Run(live, socket, 8, func(call context.Context, request []byte, confirm controlpull.Confirm) ([]byte, error) {
			if confirm != nil {
				return nil, controlpull.ErrConfiguration
			}
			return observe(call, request)
		})
	})
	return group.Wait()
}
