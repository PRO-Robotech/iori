// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/walgenesis"
)

const (
	genesisUsage      = "usage: iori-wal-owner genesis --config PATH"
	genesisProfile    = walgenesis.ProfileKindSingleNode
	genesisDeadline   = 3 * time.Minute
	genesisKubeBudget = 10 * time.Second
	genesisConnect    = 4 * time.Second
	genesisReplyAge   = 15 * time.Second
	genesisRetry      = 500 * time.Millisecond
)

var errGenesisPublicationClaimed = errors.New("WAL genesis publication was already claimed on the original SQL intake")

type genesisConfig struct {
	Origin                     string                             `json:"origin"`
	CAFile                     string                             `json:"caFile"`
	TokenFile                  string                             `json:"tokenFile"`
	Namespace                  string                             `json:"namespace"`
	Cluster                    string                             `json:"cluster"`
	NodeName                   string                             `json:"nodeName"`
	Admission                  string                             `json:"admission"`
	InstallationID             string                             `json:"installationId"`
	OwnerWorkload              kubeobserve.KindWALGenesisWorkload `json:"ownerWorkload,omitempty"`
	IntakeFile                 string                             `json:"intakeFile"`
	PostgresCAFile             string                             `json:"postgresCAFile"`
	ServerCertificateFile      string                             `json:"serverCertificateFile"`
	ReplicationCertificateFile string                             `json:"replicationCertificateFile"`
	PrimaryDSNFile             string                             `json:"primaryDSNFile"`
	StandbyDSNFile             string                             `json:"standbyDSNFile"`
	ConsumerDSNFile            string                             `json:"consumerDSNFile"`
}

type genesisIntakeData struct {
	Version                  int                                `json:"version"`
	Profile                  walgenesis.Profile                 `json:"profile"`
	InstallationID           string                             `json:"installationId"`
	Namespace                string                             `json:"namespace"`
	Cluster                  string                             `json:"cluster"`
	Admission                string                             `json:"admission"`
	AdmissionUID             string                             `json:"admissionUid"`
	AdmissionResourceVersion string                             `json:"admissionResourceVersion"`
	Nonce                    string                             `json:"nonce"`
	OwnerWorkload            kubeobserve.KindWALGenesisWorkload `json:"ownerWorkload,omitempty"`
}

type genesisIntake struct {
	genesisIntakeData
	Identity string `json:"identity"`
}

func runGenesis(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("genesis", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected Kind WAL genesis configuration")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, genesisUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, genesisUsage)
		return 2
	}

	ctx, cancel := context.WithTimeout(ctx, genesisDeadline)
	defer cancel()
	config, err := readGenesisJSON[genesisConfig](*path)
	if err != nil {
		fmt.Fprintln(stderr, "WAL genesis configuration is invalid")
		return 1
	}
	revision, err := config.publish(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	err = json.NewEncoder(stdout).Encode(struct {
		Profile         walgenesis.Profile          `json:"profile"`
		ResourceVersion kubeobserve.ResourceVersion `json:"resourceVersion"`
	}{genesisProfile, revision})
	if err != nil {
		fmt.Fprintln(stderr, "WAL genesis published, receipt output failed")
		return 1
	}
	return 0
}

func readGenesisJSON[T any](path string) (T, error) {
	var value T
	raw, err := apiconfig.ReadProjectedWALGenesisMaterial(path, 16<<10)
	if err != nil {
		return value, walgenesis.ErrUnproven
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || json.Unmarshal(canonical, &value) != nil {
		return value, walgenesis.ErrUnproven
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return value, walgenesis.ErrUnproven
	}
	expected, err := jcs.Transform(encoded)
	if err != nil || !bytes.Equal(canonical, expected) {
		return value, walgenesis.ErrUnproven
	}
	return value, nil
}

func (c genesisConfig) pinnedIntake() (genesisIntake, error) {
	intake, err := readGenesisJSON[genesisIntake](c.IntakeFile)
	admissionUID, uidErr := uuid.Parse(intake.AdmissionUID)
	nonce, nonceErr := hex.DecodeString(intake.Nonce)
	if err != nil || intake.Version != 1 || intake.Profile != genesisProfile || c.NodeName == "" ||
		!c.OwnerWorkload.Valid() || intake.OwnerWorkload != c.OwnerWorkload ||
		intake.Namespace != c.Namespace || intake.Cluster != c.Cluster || intake.Admission != c.Admission ||
		intake.InstallationID != c.InstallationID || uidErr != nil || admissionUID == uuid.Nil ||
		admissionUID.String() != intake.AdmissionUID || intake.AdmissionResourceVersion == "" ||
		intake.AdmissionResourceVersion == "0" || nonceErr != nil || len(nonce) != sha256.Size ||
		hex.EncodeToString(nonce) != intake.Nonce || bytes.Equal(nonce, make([]byte, sha256.Size)) {
		return genesisIntake{}, errors.New("WAL genesis requires the original Kind intake")
	}
	encoded, err := json.Marshal(intake.genesisIntakeData)
	if err != nil {
		return genesisIntake{}, errors.New("WAL genesis intake identity is invalid")
	}
	canonical, err := jcs.Transform(encoded)
	if err != nil || genesisDigest(canonical) != intake.Identity {
		return genesisIntake{}, errors.New("WAL genesis intake identity is invalid")
	}
	return intake, nil
}

func genesisDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func (i genesisIntake) record() walgenesis.Record {
	return walgenesis.Record{
		Namespace: i.Namespace, Name: i.Admission, InstallationID: i.InstallationID,
		UID: i.AdmissionUID, ResourceVersion: i.AdmissionResourceVersion,
	}
}

func (i genesisIntake) closedAdmission() kubeobserve.ClosedWALBootstrap {
	return kubeobserve.ClosedWALBootstrap{
		Namespace: i.Namespace, Name: i.Admission, InstallationID: i.InstallationID, UID: i.AdmissionUID,
		Profile: walauthority.Profile(i.Profile), ResourceVersion: kubeobserve.ResourceVersion(i.AdmissionResourceVersion),
		Generation: "0",
	}
}

type genesisDatabases struct {
	primary, standby, consumer *pgxpool.Config
	serverFingerprint          [sha256.Size]byte
	replication                walauthority.ReplicationClient
}

func (c genesisConfig) databases() (genesisDatabases, error) {
	failure := errors.New("WAL genesis PostgreSQL trust or credentials are invalid")
	var result genesisDatabases
	for _, binding := range []struct {
		database **pgxpool.Config
		path     string
		role     string
		suffix   string
	}{
		{&result.primary, c.PrimaryDSNFile, "iori_wal_observer", "-rw"},
		{&result.standby, c.StandbyDSNFile, "iori_wal_observer", "-ro"},
		{&result.consumer, c.ConsumerDSNFile, "iori_wal_genesis_consumer", "-rw"},
	} {
		database, err := (apiconfig.Database{DSNFile: binding.path, CAFile: c.PostgresCAFile}).Load()
		if err != nil || database.ConnConfig.User != binding.role || database.ConnConfig.Database != "iori" ||
			database.ConnConfig.Port != 5432 || len(database.ConnConfig.Fallbacks) != 0 ||
			database.ConnConfig.Host != c.Cluster+binding.suffix+"."+c.Namespace+".svc" {
			return genesisDatabases{}, failure
		}
		database.ConnConfig.ConnectTimeout = genesisConnect
		*binding.database = database
	}
	server, err := apiconfig.ReadProjectedWALGenesisMaterial(c.ServerCertificateFile, 256<<10)
	if err != nil {
		return genesisDatabases{}, failure
	}
	replication, err := apiconfig.ReadProjectedWALGenesisMaterial(c.ReplicationCertificateFile, 256<<10)
	if err != nil {
		return genesisDatabases{}, failure
	}
	pins, err := walauthority.ReadKindCNPGCertificatePins(result.primary.ConnConfig.TLSConfig.RootCAs, server, replication,
		c.Namespace, c.Cluster, time.Now())
	if err != nil {
		return genesisDatabases{}, failure
	}
	result.serverFingerprint = pins.ServerSHA256
	result.replication = pins.ReplicationClient
	return result, nil
}

func (c genesisConfig) publish(ctx context.Context) (kubeobserve.ResourceVersion, error) {
	intake, err := c.pinnedIntake()
	if err != nil {
		return "", err
	}
	admission, err := c.kubernetesAdmission(intake)
	if err != nil {
		return "", err
	}
	closed, err := kubeobserve.VerifyInitialClosedWALAdmission(ctx, admission)
	if err != nil || closed != intake.closedAdmission() {
		if published, readErr := kubeobserve.VerifyPublishedKindWALGenesis(ctx, admission, intake.closedAdmission(), intake.Identity); readErr == nil {
			return published, nil
		}
		return "", errors.New("WAL genesis original closed admission is unavailable")
	}
	databases, err := c.databases()
	if err != nil {
		return "", err
	}
	inventory := kubeobserve.KindWALGenesisInventoryConfig{
		Origin: c.Origin, RootCAs: admission.RootCAs, Credentials: admission.Credentials, Timeout: genesisKubeBudget,
		IntakeIdentity: intake.Identity, Namespace: c.Namespace, ClusterName: c.Cluster, NodeName: c.NodeName,
		OwnerWorkload: intake.OwnerWorkload,
	}
	prepared, err := prepareGenesis(ctx, admission, inventory, intake, databases)
	if err != nil {
		if errors.Is(err, errGenesisPublicationClaimed) {
			if published, readErr := kubeobserve.VerifyPublishedKindWALGenesis(ctx, admission, closed, intake.Identity); readErr == nil {
				return published, nil
			}
		}
		return "", err
	}

	consumeConfig := walgenesis.ConsumeConfig{Verification: prepared.verification, Database: databases.consumer}
	consumed := prepared.recovered
	if consumed == nil {
		// A failed spend may already be committed. A new invocation must
		// discover it by reading the durable receipt on both peers.
		fresh, err := walgenesis.Consume(ctx, consumeConfig, prepared.verified)
		if err != nil {
			return "", fmt.Errorf("WAL genesis consume failed: %w", err)
		}
		consumed = &fresh
	}
	armed, err := walgenesis.ArmKindPublication(ctx, consumeConfig, *consumed)
	if err != nil {
		if published, readErr := kubeobserve.VerifyPublishedKindWALGenesis(ctx, admission, closed, intake.Identity); readErr == nil {
			return published, nil
		}
		return "", fmt.Errorf("WAL genesis publication claim failed: %w", err)
	}
	current, err := kubeobserve.VerifyInitialClosedWALAdmission(ctx, admission)
	if err != nil || current != closed {
		return "", errors.New("WAL genesis closed admission changed after consume")
	}
	plan, err := armed.PlanFor(genesisProfile, current)
	if err != nil {
		return "", errors.New("WAL genesis consumed proof is unavailable")
	}
	ctx, cancel := context.WithDeadline(ctx, plan.ExpiresAt)
	defer cancel()
	plan.Candidate.GenesisIntakeIdentity = intake.Identity
	revision, err := kubeobserve.PublishInitialWALAdmission(ctx, admission, current, plan.Candidate)
	if err != nil {
		if published, readErr := kubeobserve.VerifyPublishedKindWALGenesis(ctx, admission, current, intake.Identity); readErr == nil {
			return published, nil
		}
		return "", errors.New("WAL genesis publication is unconfirmed")
	}
	return revision, nil
}

func (c genesisConfig) kubernetesAdmission(intake genesisIntake) (kubeobserve.WALAdmissionConfig, error) {
	roots, err := apiconfig.LoadRoots(c.CAFile)
	if err != nil {
		return kubeobserve.WALAdmissionConfig{}, errors.New("WAL genesis Kubernetes trust is invalid")
	}
	credentials, err := apiconfig.WALGenesisTokenFile(c.TokenFile)
	if err != nil {
		return kubeobserve.WALAdmissionConfig{}, errors.New("WAL genesis Kubernetes identity file is invalid")
	}
	return kubeobserve.WALAdmissionConfig{
		Origin: c.Origin, RootCAs: roots, Namespace: c.Namespace, Name: c.Admission,
		UID: intake.AdmissionUID, InstallationID: c.InstallationID, Profile: walauthority.Profile(genesisProfile),
		Timeout: genesisKubeBudget, Credentials: credentials,
	}, nil
}

type genesisPreparation struct {
	verification walgenesis.Config
	verified     walgenesis.Verified
	recovered    *walgenesis.Consumed
}

func prepareGenesis(ctx context.Context, admission kubeobserve.WALAdmissionConfig, inventory kubeobserve.KindWALGenesisInventoryConfig,
	intake genesisIntake, databases genesisDatabases,
) (genesisPreparation, error) {
	deadline, _ := ctx.Deadline()
	readCtx, cancel := context.WithDeadline(ctx, deadline.Add(-30*time.Second))
	defer cancel()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return genesisPreparation{}, errors.New("WAL genesis witness is unavailable")
	}
	defer clear(private)
	poll := time.NewTicker(genesisRetry)
	defer poll.Stop()

	// Discover once. Subsequent readiness attempts use the enrolled Pods,
	// storage, and fence, even if the original objects disappear.
	var evidence kubeobserve.KindWALGenesisInventory
	for {
		evidence, err = kubeobserve.ReadKindWALGenesisInventory(readCtx, inventory)
		if err == nil {
			break
		}
		select {
		case <-readCtx.Done():
			return genesisPreparation{}, fmt.Errorf("WAL genesis Kind inventory or writer fence unavailable: %w", err)
		case <-poll.C:
		}
	}
	inventory.Topology, inventory.NodeUID = evidence.Topology, evidence.Primary.NodeUID
	reader := genesisLineageReader{inventory: inventory, pinned: evidence, databases: databases, intake: intake}

	for {
		prepared, err := proveGenesis(readCtx, deadline, admission, reader, public, private)
		if err == nil || errors.Is(err, errGenesisPublicationClaimed) {
			return prepared, err
		}
		select {
		case <-readCtx.Done():
			return genesisPreparation{}, err
		case <-poll.C:
		}
	}
}

func proveGenesis(ctx context.Context, deadline time.Time, admission kubeobserve.WALAdmissionConfig,
	reader genesisLineageReader, public ed25519.PublicKey, private ed25519.PrivateKey,
) (genesisPreparation, error) {
	evidence, intake, databases := reader.pinned, reader.intake, reader.databases
	snapshot, err := reader.ReadInitialLineage(ctx, evidence.Topology)
	if err != nil {
		return genesisPreparation{}, errors.New("WAL genesis original SQL intake is unavailable on both peers")
	}
	state := snapshot.State
	initdbReceipt, err := json.Marshal(struct {
		IntakeIdentity string
		Inventory      string
		Marker         walgenesis.Marker
	}{intake.Identity, evidence.Digest, state.PrimaryMarker})
	if err != nil {
		return genesisPreparation{}, errors.New("WAL genesis initdb receipt is unavailable")
	}
	claim := walgenesis.Attestation{
		Version: 1, Profile: genesisProfile, Record: intake.record(), Topology: evidence.Topology,
		Marker: state.PrimaryMarker, PrimaryStorage: state.PrimaryStorage, StandbyStorage: state.StandbyStorage,
		IntakeReceipts: walgenesis.IntakeReceipts{
			FreshStorageSHA256: evidence.Digest, InitDBSHA256: genesisDigest(initdbReceipt), WriterFenceSHA256: evidence.FenceDigest,
		},
		ServerCertificate: hex.EncodeToString(databases.serverFingerprint[:]),
		ReplicationClient: walgenesis.ReplicationClient(databases.replication),
		Slot:              "_cnpg_" + strings.ReplaceAll(evidence.Topology.Standby.PodName, "-", "_"),
		MinimumFlushLSN:   snapshot.InsertLSN,
		IssuedAt:          time.Now(),
		ExpiresAt:         deadline,
	}
	payload, err := json.Marshal(claim)
	if err != nil {
		return genesisPreparation{}, errors.New("WAL genesis attestation is unavailable")
	}
	signature := ed25519.Sign(private, append([]byte(genesisProfile.SigningDomain()), payload...))
	verification := walgenesis.Config{
		Kubernetes: admission, Profile: genesisProfile, KindWitnessKey: public,
		KindPin: walgenesis.KindPin{
			AdmissionUID: intake.AdmissionUID, CNPGClusterUID: evidence.Topology.ClusterUID, NodeUID: reader.inventory.NodeUID,
		},
		Peers: map[walauthority.PeerIdentity]walauthority.PostgresPeerConfig{
			evidence.Topology.Primary.PeerIdentity: {Database: databases.primary, CertificateSHA256: databases.serverFingerprint},
			evidence.Topology.Standby.PeerIdentity: {
				Database: databases.standby, CertificateSHA256: databases.serverFingerprint, ReplicationClient: databases.replication,
			},
		},
		MaxReplyAge: genesisReplyAge,
		Lineage:     reader,
	}
	if state.PrimaryIntake == walgenesis.IntakeSpent {
		if state.PrimaryPublicationStarted {
			return genesisPreparation{}, errGenesisPublicationClaimed
		}
		proof, err := walgenesis.RecoverKindConsumption(ctx, verification, payload, signature)
		if err != nil {
			return genesisPreparation{}, fmt.Errorf("WAL genesis spent receipt or physical WAL is unconfirmed: %w", err)
		}
		return genesisPreparation{verification: verification, recovered: &proof}, nil
	}
	proof, err := walgenesis.Verify(ctx, verification, payload, signature)
	if err != nil {
		return genesisPreparation{}, fmt.Errorf("WAL genesis physical WAL and lineage verification failed: %w", err)
	}
	return genesisPreparation{verification: verification, verified: proof}, nil
}

type genesisLineageReader struct {
	inventory kubeobserve.KindWALGenesisInventoryConfig
	pinned    kubeobserve.KindWALGenesisInventory
	databases genesisDatabases
	intake    genesisIntake
}

func (r genesisLineageReader) ReadInitialLineage(ctx context.Context, topology walauthority.CNPGTopology) (walgenesis.LineageRead, error) {
	if topology != r.pinned.Topology {
		return walgenesis.LineageRead{}, walgenesis.ErrUnproven
	}
	current, err := kubeobserve.ReadKindWALGenesisInventory(ctx, r.inventory)
	if err != nil || current.Topology != topology || current.Digest != r.pinned.Digest || current.FenceDigest != r.pinned.FenceDigest {
		return walgenesis.LineageRead{}, walgenesis.ErrUnproven
	}
	standby, err := walgenesis.ReadIntake(ctx, walgenesis.IntakePeer{
		Database: r.databases.standby, Topology: topology, Identity: topology.Standby.PeerIdentity,
		CertificateSHA256: r.databases.serverFingerprint,
	})
	if err != nil {
		return walgenesis.LineageRead{}, walgenesis.ErrUnproven
	}
	primary, err := walgenesis.ReadIntake(ctx, walgenesis.IntakePeer{
		Database: r.databases.primary, Topology: topology, Identity: topology.Primary.PeerIdentity,
		CertificateSHA256: r.databases.serverFingerprint,
	})
	if err != nil || primary.Marker != standby.Marker || primary.Marker.AdmissionUID != r.intake.AdmissionUID ||
		primary.Marker.InstallationID != r.intake.InstallationID || primary.Marker.Nonce != r.intake.Nonce ||
		primary.State != standby.State || primary.ConsumeReceipt != standby.ConsumeReceipt ||
		primary.PublicationStarted != standby.PublicationStarted {
		return walgenesis.LineageRead{}, walgenesis.ErrUnproven
	}
	return walgenesis.LineageRead{
		State: walgenesis.LineageState{
			Topology: topology,
			// The CNPG stream observer checks all of these exact primary
			// facts, including the stock chart's required FIRST 1 setting.
			Primary: store.Primary{
				NodeName: topology.ClusterName, SystemIdentifier: primary.Marker.SystemIdentifier,
				Timeline: primary.Marker.Timeline, ServerAddress: primary.ServerAddress,
				SynchronousStandbyNames: fmt.Sprintf("FIRST 1 (%q)", topology.Standby.PodName), FSYNC: true, FullPageWrites: true,
			},
			PrimaryStorage: walgenesis.InstanceStorage{
				ClaimUID: current.Primary.ClaimUID, VolumeUID: current.Primary.VolumeUID, NodeUID: current.Primary.NodeUID,
			},
			StandbyStorage: walgenesis.InstanceStorage{
				ClaimUID: current.Standby.ClaimUID, VolumeUID: current.Standby.VolumeUID, NodeUID: current.Standby.NodeUID,
			},
			PrimaryMarker: primary.Marker, StandbyMarker: standby.Marker,
			PrimaryIntake: primary.State, StandbyIntake: standby.State,
			PrimaryReceipt: primary.ConsumeReceipt, StandbyReceipt: standby.ConsumeReceipt,
			PrimaryPublicationStarted: primary.PublicationStarted, StandbyPublicationStarted: standby.PublicationStarted,
			BootstrapMethod: "initdb", WriterFenceSHA256: current.FenceDigest,
		},
		InsertLSN: primary.InsertLSN,
	}, nil
}
