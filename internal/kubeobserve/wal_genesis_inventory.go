// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	genesisIntakeAnnotation = "iori.pro-robotech.io/wal-genesis-intake"
	genesisFenceName        = "iori-wal-genesis-fence"
	genesisNetworkVersion   = "networking.k8s.io/v1"
	kindStorageClass        = "standard"
	kindProvisioner         = "rancher.io/local-path"
	kindPathRoot            = "/var/local-path-provisioner/"
	kindHostnameLabel       = "kubernetes.io/hostname"
	cnpgClusterLabel        = "cnpg.io/cluster"
	cnpgDataMount           = "/var/lib/postgresql/data"
)

// KindWALGenesisWorkload identifies the two supported owners of the initial
// database fence. An omitted workload identifies the original standalone owner.
type KindWALGenesisWorkload string

const (
	KindWALGenesisStandalone KindWALGenesisWorkload = "iori-wal-owner"
	KindWALGenesisProxy      KindWALGenesisWorkload = "iori-proxy"
)

// Valid reports whether the workload has a canonical, named database fence.
func (w KindWALGenesisWorkload) Valid() bool {
	return w == "" || w == KindWALGenesisStandalone || w == KindWALGenesisProxy
}

// KindWALGenesisInventoryConfig is used only by the Kind genesis witness.
// For discovery, set the installation's Namespace, ClusterName, IntakeIdentity
// and optionally NodeName. Pin the returned Topology and NodeUID on later reads.
type KindWALGenesisInventoryConfig struct {
	Origin               string
	RootCAs              *x509.CertPool
	Credentials          CredentialProvider
	Timeout              time.Duration
	Namespace            string
	ClusterName          string
	NodeName             string
	Topology             walauthority.CNPGTopology
	IntakeIdentity       string
	ClusterUID           string
	UnifiedInstallation  bool
	AssignmentController bool
	OwnerWorkload        KindWALGenesisWorkload
	NodeUID              string
}

type KindWALGenesisStorage struct {
	ClaimName  string
	ClaimUID   string
	VolumeName string
	VolumeUID  string
	NodeName   string
	NodeUID    string
	HostPath   string
}

// KindWALGenesisInventory binds current object identities and storage specs.
// FenceDigest binds the configured NetworkPolicy and its revision. A witness
// must separately establish that the policy was enforced throughout genesis.
type KindWALGenesisInventory struct {
	Topology         walauthority.CNPGTopology
	Primary          KindWALGenesisStorage
	Standby          KindWALGenesisStorage
	ClusterCreatedAt time.Time
	FenceCreatedAt   time.Time
	Digest           string
	FenceDigest      string
}

// ReadKindWALGenesisInventory makes read-only observations with the supplied
// installation credential. A successful observation checks the initial CNPG
// topology, exact PGDATA bindings and the namespace's current ingress policies.
func ReadKindWALGenesisInventory(ctx context.Context, config KindWALGenesisInventoryConfig) (KindWALGenesisInventory, error) {
	if !config.validScope() {
		return KindWALGenesisInventory{}, ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(config.Origin, config.RootCAs, config.Credentials, config.Timeout)
	if err != nil {
		return KindWALGenesisInventory{}, err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, config.Credentials)
	if err != nil {
		return KindWALGenesisInventory{}, err
	}
	reader := kindGenesisReader{origin: origin, client: client, credential: credential}
	return reader.read(ctx, config)
}

func (c KindWALGenesisInventoryConfig) validScope() bool {
	digest, err := hex.DecodeString(c.IntakeIdentity)
	if !c.OwnerWorkload.Valid() || !nameform.OK(c.Namespace) || !nameform.OK(c.ClusterName) || len(c.ClusterName) > 60 ||
		(c.NodeName != "" && !dnsSubdomain(c.NodeName)) || err != nil || len(digest) != sha256.Size ||
		hex.EncodeToString(digest) != c.IntakeIdentity || bytes.Equal(digest, make([]byte, sha256.Size)) {
		return false
	}
	if c.Topology == (walauthority.CNPGTopology{}) {
		return c.NodeUID == "" && (c.ClusterUID == "" || c.UnifiedInstallation && genesisUID(c.ClusterUID))
	}
	return c.Topology.Valid() && c.Topology.Namespace == c.Namespace && c.Topology.ClusterName == c.ClusterName &&
		(c.ClusterUID == "" || c.ClusterUID == c.Topology.ClusterUID) &&
		c.Topology.Primary.PodName == c.ClusterName+"-1" && c.Topology.Standby.PodName == c.ClusterName+"-2" && genesisUID(c.NodeUID)
}

type kindGenesisReader struct {
	origin     url.URL
	client     *http.Client
	credential string
}

type genesisObject struct {
	name        string
	namespace   string
	uid         string
	version     ResourceVersion
	generation  uint64
	created     time.Time
	deleting    *time.Time
	labels      podLabels
	annotations podLabels
	owners      []OwnerReference
	spec        json.RawMessage
	status      json.RawMessage
}

func (r kindGenesisReader) get(ctx context.Context, path, version, kind, namespace, name string) (genesisObject, error) {
	endpoint := r.origin
	endpoint.Path = path
	raw, _, err := readKubernetesJSON(ctx, r.client, endpoint, r.credential, maxCNPGReadBytes)
	if err == nil {
		return decodeGenesisObject(raw, version, kind, namespace, name, false)
	}
	return genesisObject{}, err
}

func decodeGenesisObject(raw []byte, version, kind, namespace, name string, listItem bool) (genesisObject, error) {
	var object genesisObject
	var actualVersion, actualKind string
	var metadata json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &actualKind, "apiVersion": &actualVersion, "metadata": &metadata, "spec": &object.spec, "status": &object.status,
	}) != nil || (actualVersion != version && !(listItem && actualVersion == "")) ||
		(actualKind != kind && !(listItem && actualKind == "")) {
		return genesisObject{}, ErrInvalidResponse
	}
	if readObject(metadata, map[string]any{
		"name": &object.name, "namespace": &object.namespace, "uid": &object.uid, "resourceVersion": &object.version,
		"generation": &object.generation, "creationTimestamp": &object.created, "deletionTimestamp": &object.deleting,
		"labels": &object.labels, "annotations": &object.annotations, "ownerReferences": &object.owners,
	}) != nil || object.namespace != namespace || (name != "" && object.name != name) ||
		!dnsSubdomain(object.name) || !genesisUID(object.uid) || !validVersion(object.version) ||
		object.created.IsZero() || object.created.After(time.Now()) || !validOwnerReferences(object.owners) ||
		(kind != "ConfigMap" && (len(object.spec) == 0 || object.spec[0] != '{')) {
		return genesisObject{}, ErrInvalidResponse
	}
	return object, nil
}

func genesisUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (r kindGenesisReader) read(ctx context.Context, c KindWALGenesisInventoryConfig) (KindWALGenesisInventory, error) {
	core := "/api/v1/namespaces/" + c.Namespace
	cluster, err := r.get(ctx, "/apis/"+cnpgGroupVersion+"/namespaces/"+c.Namespace+"/clusters/"+c.ClusterName,
		cnpgGroupVersion, cnpgKind, c.Namespace, c.ClusterName)
	if err != nil || !validGenesisCluster(cluster, c) {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis CNPG Cluster: %w", genesisReadError(err))
	}
	primary, err := r.readGenesisPod(ctx, core, cluster, "1", "primary")
	if err != nil {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis primary Pod: %w", err)
	}
	standby, err := r.readGenesisPod(ctx, core, cluster, "2", "replica")
	if err != nil {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis standby Pod: %w", err)
	}
	topology := walauthority.CNPGTopology{
		Namespace: c.Namespace, ClusterName: cluster.name, ClusterUID: cluster.uid, Primary: primary.instance, Standby: standby.instance,
	}
	if !topology.Valid() || (c.Topology != (walauthority.CNPGTopology{}) && c.Topology != topology) ||
		primary.node != standby.node || (c.NodeName != "" && c.NodeName != primary.node) {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis topology or placement: %w", ErrInvalidResponse)
	}
	node, err := r.get(ctx, "/api/v1/nodes/"+primary.node, "v1", "Node", "", primary.node)
	if err != nil || !validGenesisNode(node, c.NodeUID, topology, cluster.created) {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis Node: %w", genesisReadError(err))
	}
	primaryStorage, primaryProof, err := r.readGenesisStorage(ctx, core, cluster, primary, node, "1")
	if err != nil {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis primary storage: %w", err)
	}
	standbyStorage, standbyProof, err := r.readGenesisStorage(ctx, core, cluster, standby, node, "2")
	if err != nil {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis standby storage: %w", err)
	}
	fence, err := r.readGenesisFence(ctx, c, primary.object.labels, standby.object.labels)
	if err != nil || fence.created.After(cluster.created) {
		return KindWALGenesisInventory{}, fmt.Errorf("Kind WAL genesis NetworkPolicy: %w", genesisReadError(err))
	}
	seen := make(map[string]bool, 9)
	for _, uid := range []string{topology.ClusterUID, topology.Primary.PodUID, topology.Standby.PodUID,
		primaryStorage.ClaimUID, primaryStorage.VolumeUID, standbyStorage.ClaimUID, standbyStorage.VolumeUID, node.uid, fence.uid} {
		if seen[uid] {
			return KindWALGenesisInventory{}, ErrInvalidResponse
		}
		seen[uid] = true
	}
	inventory := KindWALGenesisInventory{
		Topology: topology, Primary: primaryStorage, Standby: standbyStorage, ClusterCreatedAt: cluster.created, FenceCreatedAt: fence.created,
	}
	inventory.Digest, err = genesisDigest("iori.wal.kind-inventory.v1", c.IntakeIdentity, topology, primaryStorage, standbyStorage,
		cluster.proof(), node.proof(), primary.object.proof(), standby.object.proof(), primaryProof, standbyProof)
	if err != nil {
		return KindWALGenesisInventory{}, err
	}
	inventory.FenceDigest, err = genesisDigest("iori.wal.kind-network-policy.v1", c.IntakeIdentity, fence.proof(), fence.version)
	if err != nil {
		return KindWALGenesisInventory{}, err
	}
	if ctx.Err() != nil {
		return KindWALGenesisInventory{}, unavailable(ctx)
	}
	return inventory, nil
}

func genesisReadError(err error) error {
	if err == nil {
		return ErrInvalidResponse
	}
	return err
}

type genesisCondition struct {
	Type               string
	Status             string
	Reason             string
	ObservedGeneration uint64
}

func genesisConditionTrue(conditions []genesisCondition, name, reason string, generation uint64) bool {
	var found bool
	for _, condition := range conditions {
		if condition.Type == name {
			if found || condition.Status != "True" || (reason != "" && condition.Reason != reason) ||
				(generation != 0 && condition.ObservedGeneration != generation) {
				return false
			}
			found = true
		}
	}
	return found
}

type genesisSQLRef struct{ Name, Key string }

func validGenesisSQLRefs(refs []genesisSQLRef, unified bool) bool {
	// The database order bootstrap, when configured, precedes the WAL pair.
	order := genesisSQLRef{Name: "iori-db-order-bootstrap", Key: "application.sql"}
	if len(refs) > 0 && refs[0] == order {
		refs = refs[1:]
	}
	required := []genesisSQLRef{
		{Name: "iori-wal-observation-sql", Key: "observation.sql"},
		{Name: "iori-wal-genesis-intake", Key: "genesis.sql"},
	}
	if unified {
		required[1].Name = "iori-wal-genesis-sql"
	}
	if len(refs) < len(required) || !slices.Equal(refs[:len(required)], required) {
		return false
	}
	refs = refs[len(required):]
	// Keep the exact order of postgresql.yaml. Both Vault ledgers and the
	// workload stores are independently selectable. Job stores are one unit:
	// the chart emits four together and defers issuance until all stores exist.
	consume := func(name, key string) bool {
		if len(refs) == 0 || refs[0] != (genesisSQLRef{Name: name, Key: key}) {
			return false
		}
		refs = refs[1:]
		return true
	}
	consume("iori-vault-route-ledger-init", "attempts.sql")
	consume("iori-vault-projection-ledger-init", "journal.sql")
	const contract = "contract.sql"
	jobs := unified && consume("iori-job-ledger-init", contract)
	if jobs && (!consume("iori-job-migration-init", contract) ||
		!consume("iori-job-plan-init", contract) || !consume("iori-job-pod-reader-init", contract)) {
		return false
	}
	consume("iori-workload-fence-init", contract)
	consume("iori-workload-plan-init", contract)
	consume("iori-workload-readback-init", contract)
	if jobs && !consume("iori-job-issuance-init", contract) {
		return false
	}
	return len(refs) == 0
}

func validGenesisClusterSpec(cluster genesisObject, c KindWALGenesisInventoryConfig) bool {
	if cluster.deleting != nil || cluster.generation != 1 || cluster.annotations[genesisIntakeAnnotation] != c.IntakeIdentity ||
		(c.Topology.ClusterUID != "" && c.Topology.ClusterUID != cluster.uid) ||
		(c.ClusterUID != "" && c.ClusterUID != cluster.uid) {
		return false
	}
	var spec struct {
		Instances               int
		Bootstrap               map[string]json.RawMessage
		Replica                 *json.RawMessage
		ExternalClusters        []json.RawMessage
		WALStorage              *json.RawMessage
		Tablespaces             []json.RawMessage
		Plugins                 []json.RawMessage
		EnableSuperuserAccess   *bool
		Certificates            json.RawMessage
		ProjectedVolumeTemplate json.RawMessage
		Storage                 struct {
			StorageClass string
			PVCTemplate  *json.RawMessage
		}
	}
	if json.Unmarshal(cluster.spec, &spec) != nil || spec.Instances != 2 ||
		len(spec.Bootstrap) != 1 || spec.Replica != nil || len(spec.ExternalClusters) != 0 || spec.WALStorage != nil ||
		len(spec.Tablespaces) != 0 || len(spec.Plugins) != 0 || spec.Storage.StorageClass != kindStorageClass || spec.Storage.PVCTemplate != nil {
		return false
	}
	var initdb struct {
		Database                   string
		Owner                      string
		Secret                     struct{ Name string }
		Import                     *json.RawMessage
		PostInitApplicationSQLRefs struct {
			ConfigMapRefs []genesisSQLRef
			SecretRefs    []json.RawMessage
		}
	}
	if json.Unmarshal(spec.Bootstrap["initdb"], &initdb) != nil || initdb.Import != nil || initdb.Database != "iori" ||
		initdb.Owner != "iori_migrate" || len(initdb.PostInitApplicationSQLRefs.SecretRefs) != 0 ||
		!validGenesisSQLRefs(initdb.PostInitApplicationSQLRefs.ConfigMapRefs, c.UnifiedInstallation) {
		return false
	}
	if c.UnifiedInstallation && (!kindHelmGenesisObject(cluster.labels, cluster.annotations, c.Namespace, c.IntakeIdentity) ||
		spec.EnableSuperuserAccess == nil || *spec.EnableSuperuserAccess || initdb.Secret.Name != "iori-cnpg-owner" ||
		!sameGenesisJSON(spec.Certificates, `{"serverCASecret":"iori-postgres-ca","clientCASecret":"iori-postgres-ca",
			"serverTLSSecret":"tls-iori-postgres-server","replicationTLSSecret":"tls-iori-postgres-replication-client"}`) ||
		!sameGenesisJSON(spec.ProjectedVolumeTemplate, `{"defaultMode":292,"sources":[{"configMap":{
			"name":"iori-wal-genesis-intake","items":[{"key":"intake.json","path":"iori-wal-genesis/intake.json"}]}}]}`)) {
		return false
	}

	return true
}

func validGenesisCluster(cluster genesisObject, c KindWALGenesisInventoryConfig) bool {
	if !validGenesisClusterSpec(cluster, c) {
		return false
	}
	var status struct {
		Instances, ReadyInstances, PVCCount, TimelineID        int
		CurrentPrimary, TargetPrimary, Phase                   string
		InstanceNames, HealthyPVC                              []string
		DanglingPVC, InitializingPVC, ResizingPVC, UnusablePVC []string
		Conditions                                             []genesisCondition
	}
	names := []string{cluster.name + "-1", cluster.name + "-2"}
	return json.Unmarshal(cluster.status, &status) == nil && status.Instances == 2 && status.ReadyInstances == 2 &&
		status.PVCCount == 2 && status.TimelineID == 1 && status.CurrentPrimary == names[0] && status.TargetPrimary == names[0] &&
		status.Phase == "Cluster in healthy state" && sameGenesisNames(status.InstanceNames, names) && sameGenesisNames(status.HealthyPVC, names) &&
		len(status.DanglingPVC)+len(status.InitializingPVC)+len(status.ResizingPVC)+len(status.UnusablePVC) == 0 &&
		genesisConditionTrue(status.Conditions, "Ready", "ClusterIsReady", 1) &&
		genesisConditionTrue(status.Conditions, "Initialized", "BootstrapCompleted", 0)
}

func sameGenesisNames(actual, expected []string) bool {
	slices.Sort(actual)
	return slices.Equal(actual, expected)
}

type kindGenesisPod struct {
	object   genesisObject
	instance walauthority.CNPGInstance
	node     string
	started  time.Time
}

func (r kindGenesisReader) readGenesisPod(ctx context.Context, core string, cluster genesisObject, serial, role string) (kindGenesisPod, error) {
	name := cluster.name + "-" + serial
	object, err := r.get(ctx, core+"/pods/"+name, "v1", "Pod", cluster.namespace, name)
	if err != nil {
		return kindGenesisPod{}, err
	}
	return decodeGenesisPod(object, cluster, serial, role)
}

func decodeGenesisPod(object, cluster genesisObject, serial, role string) (kindGenesisPod, error) {
	name := cluster.name + "-" + serial
	var spec struct {
		NodeName                      string
		HostNetwork, HostPID, HostIPC bool
		EphemeralContainers           []json.RawMessage
		Volumes                       []map[string]json.RawMessage
		Containers                    []genesisPodContainer
	}
	var status struct {
		Phase      string
		PodIP      string
		StartTime  time.Time
		Conditions []genesisCondition
	}
	if object.deleting != nil || object.created.Before(cluster.created) || !kindGenesisOwned(object, cluster, serial) ||
		object.labels["cnpg.io/podRole"] != "instance" || object.labels["cnpg.io/instanceRole"] != role ||
		json.Unmarshal(object.spec, &spec) != nil || json.Unmarshal(object.status, &status) != nil ||
		!dnsSubdomain(spec.NodeName) || spec.HostNetwork || spec.HostPID || spec.HostIPC || len(spec.EphemeralContainers) != 0 ||
		status.Phase != "Running" || status.StartTime.Before(object.created) || status.StartTime.After(time.Now()) ||
		!genesisConditionTrue(status.Conditions, "Ready", "", 0) || !validGenesisDataMount(name, spec.Volumes, spec.Containers) {
		return kindGenesisPod{}, ErrInvalidResponse
	}
	ip, err := netip.ParseAddr(status.PodIP)
	if err != nil || ip.String() != status.PodIP {
		return kindGenesisPod{}, ErrInvalidResponse
	}
	return kindGenesisPod{object: object, node: spec.NodeName, started: status.StartTime, instance: walauthority.CNPGInstance{
		PodName: name, PodUID: object.uid, PodIP: ip, PeerIdentity: walauthority.PeerIdentity("cnpg-" + object.uid),
	}}, nil
}

func kindGenesisOwned(object, cluster genesisObject, serial string) bool {
	want := OwnerReference{APIVersion: cnpgGroupVersion, Kind: cnpgKind, Name: cluster.name, UID: UID(cluster.uid), Controller: true}
	return slices.Equal(object.owners, []OwnerReference{want}) && object.labels[cnpgClusterLabel] == cluster.name &&
		object.labels["cnpg.io/instanceName"] == cluster.name+"-"+serial && object.annotations["cnpg.io/nodeSerial"] == serial
}

type genesisPodContainer struct {
	Name string
	Env  []struct {
		Name, Value string
		ValueFrom   *json.RawMessage
	}
	VolumeMounts []struct {
		Name, MountPath, SubPath, SubPathExpr string
		ReadOnly                              bool
	}
}

func validGenesisDataMount(claimName string, volumes []map[string]json.RawMessage, containers []genesisPodContainer) bool {
	var pgdata bool
	for _, volume := range volumes {
		var name string
		if json.Unmarshal(volume["name"], &name) != nil || len(volume) != 2 {
			return false
		}
		if name != "pgdata" {
			if volume["emptyDir"] == nil && volume["projected"] == nil && volume["configMap"] == nil &&
				volume["secret"] == nil && volume["downwardAPI"] == nil {
				return false
			}
			continue
		}
		var claim struct {
			ClaimName string
			ReadOnly  bool
		}
		if pgdata || json.Unmarshal(volume["persistentVolumeClaim"], &claim) != nil || claim.ClaimName != claimName || claim.ReadOnly {
			return false
		}
		pgdata = true
	}
	if !pgdata || len(containers) != 1 || containers[0].Name != "postgres" {
		return false
	}
	var mounted, environment bool
	for _, mount := range containers[0].VolumeMounts {
		if mount.Name == "pgdata" {
			if mounted || mount.MountPath != cnpgDataMount || mount.ReadOnly || mount.SubPath != "" || mount.SubPathExpr != "" {
				return false
			}
			mounted = true
		} else if mount.MountPath == "/" || mount.MountPath == cnpgDataMount ||
			strings.HasPrefix(mount.MountPath, cnpgDataMount+"/") || strings.HasPrefix(cnpgDataMount, mount.MountPath+"/") {
			return false
		}
	}
	for _, variable := range containers[0].Env {
		if variable.Name == "PGDATA" {
			if environment || variable.ValueFrom != nil || variable.Value != cnpgDataMount+"/pgdata" {
				return false
			}
			environment = true
		}
	}
	return mounted && environment
}

func validGenesisNode(node genesisObject, nodeUID string, topology walauthority.CNPGTopology, clusterCreated time.Time) bool {
	var spec struct{ ProviderID, PodCIDR string }
	var status struct{ Conditions []genesisCondition }
	if node.deleting != nil || node.created.After(clusterCreated) || (nodeUID != "" && nodeUID != node.uid) ||
		node.labels[kindHostnameLabel] != node.name || json.Unmarshal(node.spec, &spec) != nil ||
		json.Unmarshal(node.status, &status) != nil || !genesisConditionTrue(status.Conditions, "Ready", "", 0) {
		return false
	}
	provider, ok := strings.CutPrefix(spec.ProviderID, "kind://")
	parts := strings.Split(provider, "/")
	if !ok || len(parts) != 3 || !slices.Contains([]string{"docker", "podman", "nerdctl"}, parts[0]) ||
		!nameform.OK(parts[1]) || parts[2] != node.name || node.name != parts[1]+"-control-plane" {
		return false
	}
	prefix, err := netip.ParsePrefix(spec.PodCIDR)
	return err == nil && prefix.Contains(topology.Primary.PodIP) && prefix.Contains(topology.Standby.PodIP)
}

func (r kindGenesisReader) readGenesisStorage(ctx context.Context, core string, cluster genesisObject, pod kindGenesisPod,
	node genesisObject, serial string,
) (KindWALGenesisStorage, [2]genesisObjectProof, error) {
	name := pod.instance.PodName
	claim, err := r.get(ctx, core+"/persistentvolumeclaims/"+name, "v1", "PersistentVolumeClaim", cluster.namespace, name)
	if err != nil {
		return KindWALGenesisStorage{}, [2]genesisObjectProof{}, err
	}
	volumeName := "pvc-" + claim.uid
	if !validGenesisClaim(claim, cluster, pod, node, serial, volumeName) {
		return KindWALGenesisStorage{}, [2]genesisObjectProof{}, ErrInvalidResponse
	}
	volume, err := r.get(ctx, "/api/v1/persistentvolumes/"+volumeName, "v1", "PersistentVolume", "", volumeName)
	if err != nil {
		return KindWALGenesisStorage{}, [2]genesisObjectProof{}, err
	}
	hostPath := kindPathRoot + volumeName + "_" + cluster.namespace + "_" + name
	if !validGenesisVolume(volume, claim, pod, node, hostPath) {
		return KindWALGenesisStorage{}, [2]genesisObjectProof{}, ErrInvalidResponse
	}
	return KindWALGenesisStorage{
		ClaimName: claim.name, ClaimUID: claim.uid, VolumeName: volume.name, VolumeUID: volume.uid, NodeName: node.name, NodeUID: node.uid, HostPath: hostPath,
	}, [2]genesisObjectProof{claim.proof(), volume.proof()}, nil
}

func validGenesisClaim(claim, cluster genesisObject, pod kindGenesisPod, node genesisObject, serial, volumeName string) bool {
	var spec struct {
		VolumeName, StorageClassName, VolumeMode string
		AccessModes                              []string
		Resources                                json.RawMessage
	}
	var status struct{ Phase string }
	decoder := json.NewDecoder(bytes.NewReader(claim.spec))
	decoder.DisallowUnknownFields() // Includes dataSource, dataSourceRef, and selector.
	return claim.deleting == nil && kindGenesisOwned(claim, cluster, serial) && claim.labels["cnpg.io/pvcRole"] == "PG_DATA" &&
		claim.annotations["cnpg.io/pvcStatus"] == "ready" && claim.annotations["pv.kubernetes.io/bind-completed"] == "yes" &&
		claim.annotations["pv.kubernetes.io/bound-by-controller"] == "yes" &&
		claim.annotations["volume.kubernetes.io/selected-node"] == node.name &&
		claim.annotations["volume.kubernetes.io/storage-provisioner"] == kindProvisioner &&
		!claim.created.Before(cluster.created) && !claim.created.After(pod.object.created) &&
		decoder.Decode(&spec) == nil && json.Unmarshal(claim.status, &status) == nil && status.Phase == "Bound" &&
		spec.VolumeName == volumeName && spec.StorageClassName == kindStorageClass && spec.VolumeMode == "Filesystem" &&
		slices.Equal(spec.AccessModes, []string{"ReadWriteOnce"})
}

func validGenesisVolume(volume, claim genesisObject, pod kindGenesisPod, node genesisObject, hostPath string) bool {
	var spec struct {
		StorageClassName, VolumeMode, PersistentVolumeReclaimPolicy string
		AccessModes                                                 []string
		Capacity                                                    json.RawMessage
		ClaimRef                                                    struct{ APIVersion, Kind, Name, Namespace, UID, ResourceVersion string }
		HostPath                                                    struct{ Path, Type string }
		NodeAffinity                                                json.RawMessage
	}
	var status struct{ Phase string }
	decoder := json.NewDecoder(bytes.NewReader(volume.spec))
	decoder.DisallowUnknownFields() // Rejects all volume sources other than hostPath.
	if volume.deleting != nil || len(volume.owners) != 0 ||
		volume.annotations["pv.kubernetes.io/provisioned-by"] != kindProvisioner ||
		volume.annotations["local.path.provisioner/selected-node"] != node.name ||
		volume.created.Before(claim.created) || volume.created.After(pod.started) ||
		decoder.Decode(&spec) != nil || json.Unmarshal(volume.status, &status) != nil || status.Phase != "Bound" ||
		spec.StorageClassName != kindStorageClass || spec.VolumeMode != "Filesystem" || spec.PersistentVolumeReclaimPolicy != "Delete" ||
		!slices.Equal(spec.AccessModes, []string{"ReadWriteOnce"}) || spec.ClaimRef.APIVersion != "v1" ||
		spec.ClaimRef.Kind != "PersistentVolumeClaim" || spec.ClaimRef.Name != claim.name || spec.ClaimRef.Namespace != claim.namespace ||
		spec.ClaimRef.UID != claim.uid || spec.HostPath.Path != hostPath || spec.HostPath.Type != "DirectoryOrCreate" {
		return false
	}
	expected := fmt.Sprintf(`{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":%q,"operator":"In","values":[%q]}]}]}}`,
		kindHostnameLabel, node.name)
	return sameGenesisJSON(spec.NodeAffinity, expected)
}

func (r kindGenesisReader) readGenesisFence(ctx context.Context, c KindWALGenesisInventoryConfig, primary, standby podLabels) (genesisObject, error) {
	endpoint := r.origin
	endpoint.Path = "/apis/" + genesisNetworkVersion + "/namespaces/" + c.Namespace + "/networkpolicies"
	query := url.Values{"limit": {fmt.Sprint(pageSize)}}
	seenNames := make(map[string]bool)
	seenTokens := make(map[string]bool)
	var revision ResourceVersion
	var fence genesisObject
	for range maxPages {
		endpoint.RawQuery = query.Encode()
		raw, _, err := readKubernetesJSON(ctx, r.client, endpoint, r.credential, maxPageBytes)
		if err != nil {
			return genesisObject{}, err
		}
		var kind, version string
		var metadata json.RawMessage
		var items []json.RawMessage
		if !utf8.Valid(raw) || readObject(raw, map[string]any{
			"apiVersion": &version, "kind": &kind, "metadata": &metadata, "items": &items,
		}) != nil || kind != "NetworkPolicyList" || version != genesisNetworkVersion || items == nil || len(items) > pageSize {
			return genesisObject{}, ErrInvalidResponse
		}
		var pageVersion ResourceVersion
		var next string
		var remaining int64
		if readObject(metadata, map[string]any{"resourceVersion": &pageVersion, "continue": &next, "remainingItemCount": &remaining}) != nil ||
			!validVersion(pageVersion) || (revision != "" && pageVersion != revision) || remaining < 0 ||
			(next == "" && remaining != 0) || (next != "" && (!visibleASCII(next, maxContinueBytes) || seenTokens[next])) {
			return genesisObject{}, ErrInvalidResponse
		}
		revision = pageVersion
		for _, raw := range items {
			policy, err := decodeGenesisObject(raw, genesisNetworkVersion, "NetworkPolicy", c.Namespace, "", true)
			if err != nil || seenNames[policy.name] {
				return genesisObject{}, ErrInvalidResponse
			}
			seenNames[policy.name] = true
			if policy.name == genesisFenceName {
				if !validGenesisFence(policy, c) {
					return genesisObject{}, ErrInvalidResponse
				}
				fence = policy
			} else if couldWidenGenesisFence(policy.spec, primary, standby) {
				return genesisObject{}, ErrInvalidResponse
			}
		}
		if next == "" {
			if fence.uid == "" {
				return genesisObject{}, ErrInvalidResponse
			}
			return fence, nil
		}
		seenTokens[next] = true
		query.Set("continue", next)
	}
	return genesisObject{}, ErrLimit
}

func validGenesisFence(policy genesisObject, c KindWALGenesisInventoryConfig) bool {
	if !c.OwnerWorkload.Valid() {
		return false
	}
	workload := c.OwnerWorkload
	if c.AssignmentController {
		if !c.UnifiedInstallation || workload != KindWALGenesisProxy {
			return false
		}
		workload = "iori-controller"
	}
	if workload == "" {
		workload = KindWALGenesisStandalone
	}
	metrics := ""
	if c.UnifiedInstallation {
		// Bind the exact CNPG metrics reader without admitting any SQL peer.
		metrics = `,
			{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-observability"}},
				"podSelector":{"matchLabels":{"app.kubernetes.io/name":"vmagent",
				"app.kubernetes.io/instance":"iori-observability","app.kubernetes.io/component":"monitoring",
				"app.kubernetes.io/part-of":"iori-observability","managed-by":"vm-operator"}}}],
			"ports":[{"protocol":"TCP","port":9187}]}`
	}
	expected := fmt.Sprintf(`{
		"podSelector":{"matchLabels":{"cnpg.io/cluster":%q}},
		"policyTypes":["Ingress"],
		"ingress":[
			{"from":[
				{"podSelector":{"matchLabels":{"cnpg.io/cluster":%q}}},
				{"podSelector":{"matchLabels":{"app.kubernetes.io/name":%q,"app.kubernetes.io/instance":%q}}}
			],"ports":[{"protocol":"TCP","port":5432}]},
			{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"prt-cnpg"}}}],
			"ports":[{"protocol":"TCP","port":8000}]}%s
		]
	}`, c.ClusterName, c.ClusterName, workload, workload, metrics)
	return policy.deleting == nil && policy.annotations[genesisIntakeAnnotation] == c.IntakeIdentity && sameGenesisJSON(policy.spec, expected) &&
		(!c.UnifiedInstallation || kindHelmGenesisObject(policy.labels, policy.annotations, c.Namespace, c.IntakeIdentity))
}

type genesisLabelSelector struct {
	MatchLabels      podLabels
	MatchExpressions []struct {
		Key, Operator string
		Values        []string
	}
}

func couldWidenGenesisFence(raw json.RawMessage, primary, standby podLabels) bool {
	var spec struct {
		PodSelector *genesisLabelSelector
		PolicyTypes []string
		Ingress     []json.RawMessage
	}
	if json.Unmarshal(raw, &spec) != nil || spec.PodSelector == nil {
		return true
	}
	if len(spec.Ingress) == 0 || (len(spec.PolicyTypes) != 0 && !slices.Contains(spec.PolicyTypes, "Ingress")) {
		return false
	}
	return spec.PodSelector.matches(primary) || spec.PodSelector.matches(standby)
}

func (s genesisLabelSelector) matches(labels podLabels) bool {
	for key, value := range s.MatchLabels {
		if actual, ok := labels[key]; !ok || actual != value {
			return false
		}
	}
	for _, requirement := range s.MatchExpressions {
		value, present := labels[requirement.Key]
		switch requirement.Operator {
		case "In":
			if !present || !slices.Contains(requirement.Values, value) {
				return false
			}
		case "NotIn":
			if present && slices.Contains(requirement.Values, value) {
				return false
			}
		case "Exists":
			if !present {
				return false
			}
		case "DoesNotExist":
			if present {
				return false
			}
		default:
			return true // An unknown operator cannot establish disjointness.
		}
	}
	return true
}

type genesisObjectProof struct {
	Name, Namespace, UID string
	CreatedAt            time.Time
	Generation           uint64
	Spec                 json.RawMessage
}

func (o genesisObject) proof() genesisObjectProof {
	return genesisObjectProof{Name: o.name, Namespace: o.namespace, UID: o.uid, CreatedAt: o.created, Generation: o.generation, Spec: o.spec}
}

func genesisDigest(domain string, fields ...any) (string, error) {
	raw, err := json.Marshal(fields)
	if err != nil {
		return "", ErrInvalidResponse
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", ErrInvalidResponse
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), canonical...))
	return hex.EncodeToString(sum[:]), nil
}

func sameGenesisJSON(actual json.RawMessage, expected string) bool {
	canonical, err := jcs.Transform(actual)
	if err != nil {
		return false
	}
	want, err := jcs.Transform([]byte(expected))
	return err == nil && bytes.Equal(canonical, want)
}

// ReadInitialKindWALGenesisCluster binds the original object and closed writer
// fence before the intake is projected and CNPG can run its bootstrap SQL.
func ReadInitialKindWALGenesisCluster(ctx context.Context, config KindWALGenesisInventoryConfig) (string, error) {
	if !config.UnifiedInstallation || !config.validScope() {
		return "", ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(config.Origin, config.RootCAs, config.Credentials, config.Timeout)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, config.Credentials)
	if err != nil {
		return "", err
	}
	reader := kindGenesisReader{origin: origin, client: client, credential: credential}
	cluster, err := reader.get(ctx, "/apis/"+cnpgGroupVersion+"/namespaces/"+config.Namespace+"/clusters/"+config.ClusterName,
		cnpgGroupVersion, cnpgKind, config.Namespace, config.ClusterName)
	if err != nil || !validGenesisClusterSpec(cluster, config) {
		return "", fmt.Errorf("Kind WAL genesis initial CNPG Cluster: %w", genesisReadError(err))
	}
	fence, err := reader.get(ctx, "/apis/"+genesisNetworkVersion+"/namespaces/"+config.Namespace+"/networkpolicies/"+genesisFenceName,
		genesisNetworkVersion, "NetworkPolicy", config.Namespace, genesisFenceName)
	if err != nil || !validGenesisFence(fence, config) || fence.created.After(cluster.created) || cluster.uid == fence.uid {
		return "", fmt.Errorf("Kind WAL genesis initial NetworkPolicy: %w", genesisReadError(err))
	}
	return cluster.uid, nil
}
