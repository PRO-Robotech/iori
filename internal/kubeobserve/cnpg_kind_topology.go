// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const maxKindCNPGReadTime = 2500 * time.Millisecond

var _ walauthority.KindCNPGTopologyReader = (*WALAdmissionReader)(nil)

// ResolveKindCNPGTopology resolves runtime Pod addresses for the original Kind
// peers. Its observation binds the Kubernetes objects the SQL observer must
// recheck across the proof.
func (r *WALAdmissionReader) ResolveKindCNPGTopology(ctx context.Context, enrolled walauthority.CNPGTopology,
	placement walauthority.KindCNPGPlacement,
) (walauthority.CNPGTopology, walauthority.KindCNPGObservation, error) {
	if r.config.Profile != walauthority.ProfileKindSingleNode || enrolled.Namespace != r.config.Namespace ||
		!validKindCNPGEnrollment(enrolled, placement) {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, ErrInvalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, min(r.config.Timeout, maxKindCNPGReadTime))
	defer cancel()
	credential, err := readCredential(ctx, r.config.Credentials)
	if err != nil {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, err
	}
	reader := kindGenesisReader{origin: r.endpoint, client: r.client, credential: credential}
	core := "/api/v1/namespaces/" + enrolled.Namespace
	clusterPath := "/apis/" + cnpgGroupVersion + "/namespaces/" + enrolled.Namespace + "/clusters/" + enrolled.ClusterName
	var cluster, node, primaryPod, standbyPod, primaryClaim, standbyClaim, primaryVolume, standbyVolume genesisObject
	reads, reading := errgroup.WithContext(ctx)
	for _, request := range []struct {
		path, version, kind, namespace, name string
		object                               *genesisObject
	}{
		{clusterPath, cnpgGroupVersion, cnpgKind, enrolled.Namespace, enrolled.ClusterName, &cluster},
		{"/api/v1/nodes/" + placement.NodeName, "v1", "Node", "", placement.NodeName, &node},
		{core + "/pods/" + enrolled.Primary.PodName, "v1", "Pod", enrolled.Namespace, enrolled.Primary.PodName, &primaryPod},
		{core + "/pods/" + enrolled.Standby.PodName, "v1", "Pod", enrolled.Namespace, enrolled.Standby.PodName, &standbyPod},
		{core + "/persistentvolumeclaims/" + enrolled.Primary.PodName, "v1", "PersistentVolumeClaim", enrolled.Namespace, enrolled.Primary.PodName, &primaryClaim},
		{core + "/persistentvolumeclaims/" + enrolled.Standby.PodName, "v1", "PersistentVolumeClaim", enrolled.Namespace, enrolled.Standby.PodName, &standbyClaim},
		{"/api/v1/persistentvolumes/" + placement.Primary.VolumeName, "v1", "PersistentVolume", "", placement.Primary.VolumeName, &primaryVolume},
		{"/api/v1/persistentvolumes/" + placement.Standby.VolumeName, "v1", "PersistentVolume", "", placement.Standby.VolumeName, &standbyVolume},
	} {
		reads.Go(func() error {
			object, err := reader.get(reading, request.path, request.version, request.kind, request.namespace, request.name)
			if err != nil {
				return fmt.Errorf("Kind WAL runtime %s %s: %w", request.kind, request.name, err)
			}
			*request.object = object
			return nil
		})
	}
	if err := reads.Wait(); err != nil {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, err
	}
	if !validKindCNPGCluster(cluster, enrolled) {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime Cluster: %w", ErrInvalidResponse)
	}
	primary, err := decodeGenesisPod(primaryPod, cluster, "1", "primary")
	if err != nil || primary.instance.PodUID != enrolled.Primary.PodUID || primary.node != placement.NodeName {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime primary Pod: %w", ErrInvalidResponse)
	}
	standby, err := decodeGenesisPod(standbyPod, cluster, "2", "replica")
	if err != nil || standby.instance.PodUID != enrolled.Standby.PodUID || standby.node != placement.NodeName {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime standby Pod: %w", ErrInvalidResponse)
	}
	resolved := enrolled
	resolved.Primary.PodIP = primary.instance.PodIP
	resolved.Standby.PodIP = standby.instance.PodIP
	if !resolved.Valid() || !validGenesisNode(node, placement.NodeUID, resolved, cluster.created) {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime Pod addresses or Node: %w", ErrInvalidResponse)
	}
	if !validKindCNPGStorage(primaryClaim, primaryVolume, cluster, node, primary, "1", placement.Primary) {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime primary storage: %w", ErrInvalidResponse)
	}
	if !validKindCNPGStorage(standbyClaim, standbyVolume, cluster, node, standby, "2", placement.Standby) {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, fmt.Errorf("Kind WAL runtime standby storage: %w", ErrInvalidResponse)
	}
	if ctx.Err() != nil {
		return walauthority.CNPGTopology{}, walauthority.KindCNPGObservation{}, unavailable(ctx)
	}
	return resolved, walauthority.KindCNPGObservation{
		CNPGTopologyObservation: walauthority.CNPGTopologyObservation{
			ClusterVersion: string(cluster.version), PrimaryVersion: string(primaryPod.version), StandbyVersion: string(standbyPod.version),
		},
		NodeVersion: string(node.version), PrimaryClaimVersion: string(primaryClaim.version), PrimaryVolumeVersion: string(primaryVolume.version),
		StandbyClaimVersion: string(standbyClaim.version), StandbyVolumeVersion: string(standbyVolume.version),
	}, nil
}

func validKindCNPGEnrollment(topology walauthority.CNPGTopology, placement walauthority.KindCNPGPlacement) bool {
	if !topology.Valid() || !placement.Valid() || topology.Primary.PodName != topology.ClusterName+"-1" ||
		topology.Standby.PodName != topology.ClusterName+"-2" {
		return false
	}
	seen := make(map[string]bool, 8)
	for _, uid := range []string{topology.ClusterUID, topology.Primary.PodUID, topology.Standby.PodUID, placement.NodeUID,
		placement.Primary.ClaimUID, placement.Primary.VolumeUID, placement.Standby.ClaimUID, placement.Standby.VolumeUID} {
		if seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func validKindCNPGCluster(cluster genesisObject, enrolled walauthority.CNPGTopology) bool {
	var instances, readyInstances, desiredInstances int
	var currentPrimary, targetPrimary string
	var instanceNames []string
	return cluster.deleting == nil && cluster.uid == enrolled.ClusterUID &&
		readObject(cluster.spec, map[string]any{"instances": &desiredInstances}) == nil && desiredInstances == 2 &&
		readObject(cluster.status, map[string]any{
			"currentPrimary": &currentPrimary, "targetPrimary": &targetPrimary, "instances": &instances,
			"readyInstances": &readyInstances, "instanceNames": &instanceNames,
		}) == nil && currentPrimary == enrolled.Primary.PodName && targetPrimary == currentPrimary &&
		instances == 2 && readyInstances == 2 && sameGenesisNames(instanceNames, []string{enrolled.Primary.PodName, enrolled.Standby.PodName})
}

func validKindCNPGStorage(claim, volume, cluster, node genesisObject, pod kindGenesisPod, serial string, pin walauthority.KindCNPGVolume) bool {
	hostPath := kindPathRoot + pin.VolumeName + "_" + cluster.namespace + "_" + pod.instance.PodName
	return claim.uid == pin.ClaimUID && volume.uid == pin.VolumeUID &&
		validGenesisClaim(claim, cluster, pod, node, serial, pin.VolumeName) && validGenesisVolume(volume, claim, pod, node, hostPath)
}
