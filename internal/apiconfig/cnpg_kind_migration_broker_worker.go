// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const cnpgKindMigrationApprovalKeyPath = "/api/v1/namespaces/prt-iori/configmaps/iori-certificates-public"

type cnpgKindMigrationBrokerProfile struct {
	Version                 int    `json:"version"`
	RecipientUID            string `json:"recipientUid"`
	OpenBaoServerSPKISHA256 string `json:"openBaoServerSpkiSha256"`
}

type cnpgKindMigrationBrokerWorker struct {
	reader *cnpgKindReader
	peer   *cnpgKindAuditPeer
	keys   cnpgKindPublicKeys
}

type cnpgKindMigrationBrokerPorts struct {
	endpoint           AssignmentDatabaseQualificationEndpoint
	claim, lease, done *ownerhttp.Client
	password           dbordereffect.ReadCNPGMigrationStagedPassword
	approval           ed25519.PublicKey
	recipientUID       string
	close              func()
}

func (w cnpgKindMigrationBrokerWorker) open(ctx context.Context) (cnpgKindMigrationBrokerPorts, error) {
	var out cnpgKindMigrationBrokerPorts
	root := cnpgKindAuditProfile
	raw, err := readMaterial(root+"migration-broker.json", 4096, false)
	if err != nil {
		return out, err
	}
	var profile cnpgKindMigrationBrokerProfile
	if err := decodeStrictJSON(raw, &profile, "CNPG migration broker holder"); err != nil || profile.Version != 1 || !jwsv1.ValidJTI(profile.RecipientUID) {
		return out, dborderowner.ErrDenied
	}
	actor, err := w.peer.guardActor(ctx, cnpgKindQualifierAccountPath)
	if err != nil || actor.UID != profile.RecipientUID {
		return out, dborderowner.ErrUnavailable
	}
	endpoint, err := w.keys.projectionEndpoint()
	if err != nil {
		return out, err
	}
	open := func(path string) (*ownerhttp.Client, error) {
		return newCNPGKindProjectionClient(endpoint, qualificationCaptureTargetURI, path,
			kindidentity.JobMigrationBrokerPacketLimit, kindidentity.JobMigrationBrokerPacketLimit)
	}
	pull, err := open(kindidentity.JobMigrationBrokerClaimPath)
	if err != nil {
		return out, err
	}
	lease, err := open(kindidentity.JobMigrationBrokerLeasePath)
	if err != nil {
		return out, err
	}
	finish, err := open(kindidentity.JobMigrationBrokerCompletePath)
	if err != nil {
		return out, err
	}
	pin, err := ownerFingerprint(profile.OpenBaoServerSPKISHA256)
	if err != nil || profile.OpenBaoServerSPKISHA256 == endpoint.PeerSPKISHA256 || profile.OpenBaoServerSPKISHA256 == w.keys.platformServer {
		return out, dborderowner.ErrDenied
	}
	ca := root + "migration-openbao-ca.crt"
	roots, err := LoadRoots(ca)
	if err != nil {
		return out, err
	}
	approval, err := w.approvalKey(ctx)
	if err != nil {
		return out, err
	}
	login := kindidentity.CNPGMigrationHolderLogin{
		RecipientUID: profile.RecipientUID, ServerSPKISHA256: pin,
		Projection: kindidentity.DatabaseOfferReadConfig{
			OpenBaoOrigin: databaseOpenBaoOrigin, OpenBaoCAFile: ca,
			KubernetesTokenFile: cnpgKindAuditKube + "token", OfferTokenFile: cnpgKindAuditKube + "migration-holder.token",
			PodName: os.Getenv("IORI_CONTROLLER_POD_NAME"), PodUID: os.Getenv("IORI_CONTROLLER_POD_UID"),
		},
	}
	password, release, err := dbordereffect.OpenCNPGMigrationStagedPasswordReader(dbordereffect.CNPGMigrationOpenBaoStageConfig{
		Vault: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, Namespace: kindidentity.CNPGMigrationStageVaultNamespace,
			KVMount: dbordereffect.CNPGMigrationStagingMount, AuthMode: vaultkv.AuthProtectedOAuth},
		RootCAs: roots, ServerSPKISHA256: pin, Timeout: 3 * time.Second, Issue: login.Issue, RecipientUID: profile.RecipientUID,
	})
	if err != nil {
		return out, err
	}
	return cnpgKindMigrationBrokerPorts{endpoint: endpoint, claim: pull, lease: lease, done: finish, password: password,
		approval: approval, recipientUID: profile.RecipientUID, close: release}, nil
}

func (w cnpgKindMigrationBrokerWorker) approvalKey(ctx context.Context) (ed25519.PublicKey, error) {
	raw, err := w.peer.get(ctx, cnpgKindMigrationApprovalKeyPath, false)
	if err != nil {
		return nil, err
	}
	var public cnpgKindGuardObject
	if err := json.Unmarshal(raw, &public); err != nil || !public.Immutable || len(public.BinaryData) != 0 ||
		!public.matches("ConfigMap", "prt-iori", "iori-certificates-public", "bao-certificates") {
		return nil, dborderowner.ErrDenied
	}
	key, err := decodeProofKey(public.Data["iori-api-migration-approval.ed25519"])
	if err != nil || key.Equal(w.keys.approval) || key.Equal(w.keys.capture) || key.Equal(w.keys.audit) || key.Equal(w.keys.signer.Public()) {
		return nil, dborderowner.ErrDenied
	}
	return key, nil
}

func (w cnpgKindMigrationBrokerWorker) run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	worker := uuid.NewString()
	var ports cnpgKindMigrationBrokerPorts
	defer func() {
		if ports.close != nil {
			ports.close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if w.reader.audit.publicationReady() {
				if ports.claim == nil {
					start, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
					ports, _ = w.open(start)
					stop()
				}
				if ports.claim != nil {
					_ = w.reconcile(ctx, worker, ports)
				}
			}
			timer.Reset(250 * time.Millisecond)
		}
	}
}

func (w cnpgKindMigrationBrokerWorker) reconcile(ctx context.Context, worker string, ports cnpgKindMigrationBrokerPorts) error {
	probe, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	work, err := kindidentity.ClaimJobMigrationBrokerWork(probe, ports.claim, worker)
	stop()
	if err != nil || work == nil {
		return err
	}
	if work.Intent.RecipientUID != ports.recipientUID {
		return dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, work.Until)
	defer cancel()
	for ctx.Err() == nil {
		result, err := w.execute(ctx, ports, *work)
		if err == nil {
			current, err := w.keys.projectionEndpoint()
			if err != nil || current != ports.endpoint {
				return dborderowner.ErrUnavailable
			}
			return kindidentity.CompleteJobMigrationBrokerWork(ctx, ports.done, *work, result)
		}
		// The local material reader can deny an individual read during a
		// transient authority change. Only verified SQL results are durable.
		delay := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			delay.Stop()
		case <-delay.C:
		}
	}
	return dborderowner.ErrUnavailable
}

func (w cnpgKindMigrationBrokerWorker) execute(ctx context.Context, ports cnpgKindMigrationBrokerPorts,
	work kindidentity.JobMigrationBrokerWork,
) (kindidentity.JobMigrationBrokerResult, error) {
	var empty kindidentity.JobMigrationBrokerResult
	intent := work.Intent
	readLease := func(ctx context.Context, request dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
		if request != intent.Lease.Request {
			return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
		}
		endpoint, err := w.keys.projectionEndpoint()
		if err != nil || endpoint != ports.endpoint {
			return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
		}
		return kindidentity.ConfirmJobMigrationBrokerLease(ctx, ports.lease, work)
	}
	if intent.Operation == kindidentity.JobMigrationBrokerDrain {
		if err := dbordereffect.DrainCNPGMigrationBroker(ctx, intent.Lease, w.reader.localMigrationMachineTLS, readLease); err != nil {
			return empty, err
		}
		return kindidentity.JobMigrationBrokerResult{Outcome: kindidentity.JobMigrationBrokerDrained}, nil
	}
	if intent.Handoff == nil || intent.Permit == nil || !intent.Permit.ValidForLease(ports.approval, intent.Lease.Request, time.Now()) {
		return empty, dborderowner.ErrDenied
	}
	if current, err := w.approvalKey(ctx); err != nil || !current.Equal(ports.approval) {
		return empty, dborderowner.ErrUnavailable
	}
	database, job, err := w.keys.migrationReadbacks(intent.Lease, *intent.Permit, *intent.Handoff)
	if err != nil {
		return empty, err
	}
	approved := intent.Permit.Approval.Target.Job
	verify, err := dbordereffect.NewCNPGMigrationVerifier(ports.approval,
		func(ctx context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
			if key != approved.Key {
				return dbordereffect.CNPGMigrationState{}, dborderowner.ErrDenied
			}
			fact, err := database(ctx, subject, order, version)
			if err != nil {
				return dbordereffect.CNPGMigrationState{}, err
			}
			return cnpgMigrationState(order, version, approved, fact)
		})
	if err != nil {
		return empty, err
	}
	broker, err := dbordereffect.NewCNPGMigrationBroker(verify, job, w.reader.localMigrationMachineTLS)
	if err != nil {
		return empty, err
	}
	execute, err := dbordereffect.NewCNPGMigrationBrokerExecution(broker, readLease, ports.password)
	if err != nil {
		return empty, err
	}
	pod := intent.Handoff.Witness.Pod
	identity, err := execute.Issue(ctx, intent.Lease, *intent.Permit, dbordereffect.CNPGMigrationPod{Name: pod.PodName, UID: pod.PodUID})
	if err != nil {
		return empty, err
	}
	return kindidentity.JobMigrationBrokerResult{Outcome: kindidentity.JobMigrationBrokerIssued, SQL: &identity}, nil
}
