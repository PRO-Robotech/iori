// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	installedControllerMaterial         = "/var/run/iori/controller/"
	installedControllerProxyCertificate = installedControllerMaterial + "proxy-server.crt"
)

// Keep the files used by the observer and its renewal check in one
// AtomicWriter mount, independently of what a replaced config might request.
func (c genesisConfig) installedWALObservationPaths() bool {
	const dir = kindWALGenesisMount + "/"
	return c.PrimaryDSNFile == dir+"primary.dsn" && c.StandbyDSNFile == dir+"standby.dsn" &&
		c.PostgresCAFile == dir+"postgres-ca.crt" && c.ServerCertificateFile == dir+"postgres-server.crt" &&
		c.ReplicationCertificateFile == dir+"postgres-replication.crt" && c.ConsumerDSNFile == dir+"consumer.dsn" &&
		c.TokenFile == dir+"token" && c.CAFile == dir+"kube-ca.crt"
}

// Reuse the exact reviewed placement, projected token and read-only CNPG
// identities from genesis. The one-use SQL consumer is never a runtime peer.
func (c genesisConfig) observationBackend(pinned genesisIntake) (walOwnerConfiguration, error) {
	if _, err := c.validateIntake(pinned); err != nil || c.LocalWorkload || !c.AssignmentController ||
		c.TemplateIdentity == "" || c.OwnerWorkload != kubeobserve.KindWALGenesisProxy ||
		c.Cluster != "iori-postgres" || c.Namespace != "prt-iori" ||
		!c.installedWALObservationPaths() {
		return walOwnerConfiguration{}, errors.New("WAL observations require the controller's original Kind installation")
	}
	profile := walOwnerConfiguration{
		InstallationID: c.InstallationID, Profile: walauthority.ProfileKindSingleNode,
		Timeout: Duration(walObservationTimeout), expectedIntake: &pinned, assignmentController: true,
		Kubernetes:       &walOwnerKubernetes{Origin: c.Origin, CAFile: c.CAFile, TokenFile: c.TokenFile, Namespace: c.Namespace, Name: c.Admission},
		KindInstallation: &walOwnerKindInstallation{Cluster: c.Cluster, NodeName: c.NodeName, TemplateIdentity: c.TemplateIdentity},
		Postgres: &walOwnerPostgres{
			MaxReplyAge:                    Duration(30 * time.Second),
			CNPGServerCertificateFile:      c.ServerCertificateFile,
			CNPGReplicationCertificateFile: c.ReplicationCertificateFile,
			Peers: map[string]walPeer{
				"primary": {DSNFile: c.PrimaryDSNFile, CAFile: c.PostgresCAFile},
				"standby": {DSNFile: c.StandbyDSNFile, CAFile: c.PostgresCAFile},
			},
		},
	}
	return profile, profile.validateKindWALPlacement()
}

func loadWALObservationEndpoint(material MTLS, serverCertificate string) (ownerhttp.Config, error) {
	transport, identity, err := loadV2ControllerEndpoint(ReadOwner{
		Origin: installationProxyWALOrigin, PeerURI: installationProxyServerURI, TLS: material,
	}, walObservationTimeout)
	if err != nil || identity.ClientURI != installationControllerProxyURI {
		return ownerhttp.Config{}, errors.New("WAL observations require the installed controller client identity")
	}
	pin, err := installedProxyServerPin(serverCertificate, transport, installationProxyWALOrigin)
	if err != nil || pin == ([sha256.Size]byte{}) || pin == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
		return ownerhttp.Config{}, errors.New("invalid WAL publication server identity")
	}
	transport.Path, transport.PeerSPKISHA256 = walObservationPath, pin
	return transport, nil
}

func (c genesisConfig) runWALObservations(ctx context.Context, pinned genesisIntake, serve func(context.Context) error) (result error) {
	profile, err := c.observationBackend(pinned)
	if err != nil {
		return err
	}
	endpoint, err := loadWALObservationEndpoint(MTLS{
		CAFile:          installedControllerMaterial + "backend-servers-ca.crt",
		CertificateFile: installedControllerMaterial + "controller-wal.crt",
		KeyFile:         installedControllerMaterial + "controller-wal.key",
	}, installedControllerProxyCertificate)
	if err != nil {
		return err
	}
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	observe, release, err := walauthority.NewKindObservationController(live, c.InstallationID, walObservationTimeout, profile.backendOpener(live))
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, release()) }()
	var group errgroup.Group
	group.Go(func() error {
		defer cancel()
		err := ownerhttp.RunObserver(live, endpoint, 8, observe)
		if live.Err() != nil && errors.Is(err, live.Err()) {
			return nil
		}
		return err
	})
	group.Go(func() error {
		defer cancel()
		return serve(live)
	})
	return group.Wait()
}
