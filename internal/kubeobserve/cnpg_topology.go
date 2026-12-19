// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"net/netip"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	cnpgGroupVersion = "postgresql.cnpg.io/v1"
	cnpgKind         = "Cluster"
	maxCNPGReadBytes = 1 << 20
)

var _ walauthority.CNPGTopologyReader = (*WALAdmissionReader)(nil)

// ObserveCNPGTopology uses the same pinned Kubernetes origin and credentials
// as WAL admission. Every object is read by exact name using a current GET.
func (r *WALAdmissionReader) ObserveCNPGTopology(ctx context.Context,
	topology walauthority.CNPGTopology,
) (walauthority.CNPGTopologyObservation, error) {
	if !topology.Valid() {
		return walauthority.CNPGTopologyObservation{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, r.config.Credentials)
	if err != nil {
		return walauthority.CNPGTopologyObservation{}, err
	}

	var observation walauthority.CNPGTopologyObservation
	live := topology
	reads, reading := errgroup.WithContext(ctx)
	reads.Go(func() error {
		cluster, err := r.readCNPGObject(reading, credential, "/apis/"+cnpgGroupVersion+"/namespaces/"+topology.Namespace+"/clusters/"+topology.ClusterName)
		if err != nil {
			return err
		}
		version, err := cnpgClusterVersion(cluster, topology)
		observation.ClusterVersion = version
		return err
	})
	reads.Go(func() error {
		version, ip, err := r.cnpgPodVersion(reading, credential, topology, topology.Primary)
		observation.PrimaryVersion, live.Primary.PodIP = version, ip
		return err
	})
	reads.Go(func() error {
		version, ip, err := r.cnpgPodVersion(reading, credential, topology, topology.Standby)
		observation.StandbyVersion, live.Standby.PodIP = version, ip
		return err
	})
	if err := reads.Wait(); err != nil {
		return walauthority.CNPGTopologyObservation{}, err
	}
	// A move is meaningful only after all three exact reads succeeded.
	// A changed address must not mask a failed sibling read or a duplicate IP.
	if live != topology {
		if !live.Valid() {
			return walauthority.CNPGTopologyObservation{}, ErrInvalidResponse
		}
		return walauthority.CNPGTopologyObservation{}, walauthority.ErrCNPGAddressChanged
	}
	return observation, nil
}

func (r *WALAdmissionReader) readCNPGObject(ctx context.Context, credential, path string) ([]byte, error) {
	endpoint := r.endpoint
	endpoint.Path = path
	raw, _, err := readKubernetesJSON(ctx, r.client, endpoint, credential, maxCNPGReadBytes)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, ErrInvalidResponse
	}
	return raw, nil
}

func cnpgClusterVersion(raw []byte, topology walauthority.CNPGTopology) (string, error) {
	var kind, version string
	var metadata, status json.RawMessage
	if err := readObject(raw, map[string]any{"kind": &kind, "apiVersion": &version, "metadata": &metadata, "status": &status}); err != nil || kind != cnpgKind || version != cnpgGroupVersion {
		return "", ErrInvalidResponse
	}
	var name, namespace, uid string
	var resourceVersion ResourceVersion
	var deletionTimestamp *time.Time
	if err := readObject(metadata, map[string]any{
		"name": &name, "namespace": &namespace, "uid": &uid, "resourceVersion": &resourceVersion, "deletionTimestamp": &deletionTimestamp,
	}); err != nil || name != topology.ClusterName || namespace != topology.Namespace || uid != topology.ClusterUID ||
		!validVersion(resourceVersion) || deletionTimestamp != nil {
		return "", ErrInvalidResponse
	}
	var currentPrimary, targetPrimary string
	if err := readObject(status, map[string]any{"currentPrimary": &currentPrimary, "targetPrimary": &targetPrimary}); err != nil || currentPrimary != topology.Primary.PodName || targetPrimary != currentPrimary {
		return "", ErrInvalidResponse
	}
	return string(resourceVersion), nil
}

func (r *WALAdmissionReader) cnpgPodVersion(ctx context.Context, credential string, topology walauthority.CNPGTopology,
	instance walauthority.CNPGInstance,
) (string, netip.Addr, error) {
	raw, err := r.readCNPGObject(ctx, credential, "/api/v1/namespaces/"+topology.Namespace+"/pods/"+instance.PodName)
	if err != nil {
		return "", netip.Addr{}, err
	}
	var pod podJSON
	if err := pod.decode(raw, true); err != nil || pod.Namespace != topology.Namespace || pod.Name != instance.PodName ||
		string(pod.UID) != instance.PodUID || pod.HostNetwork ||
		pod.Phase != PodRunning || pod.Ready != ReadyTrue || pod.DeletionTimestamp != nil {
		return "", netip.Addr{}, ErrInvalidResponse
	}
	ip, err := netip.ParseAddr(pod.podIP)
	if err != nil || ip.String() != pod.podIP {
		return "", netip.Addr{}, ErrInvalidResponse
	}
	for _, owner := range pod.OwnerReferences {
		if owner.Controller && owner.APIVersion == cnpgGroupVersion && owner.Kind == cnpgKind &&
			owner.Name == topology.ClusterName && string(owner.UID) == topology.ClusterUID {
			return string(pod.ResourceVersion), ip, nil
		}
	}
	return "", netip.Addr{}, ErrInvalidResponse
}
