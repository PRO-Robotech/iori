// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
)

var nativePodReadAccess = nativeJobReadAccess{
	login: "iori_job_pod_reader", role: "iori_job_pod_reader_runtime", schema: "iori_job_pod_native",
	function:   "iori_job_pod_native.read_admitted_pod(text,uuid,text,uuid,text,uuid)",
	bodyDigest: "c09eeb33599ad1ce5d74ef4089a16167f643adf26364e34d3ddb28d8f4132db2",
}

// NativeJobPodQuery is selected by Kubernetes TokenReview and the current
// account Namespace. A signed guard proof must recheck the same coordinates.
type NativeJobPodQuery struct {
	Namespace, NamespaceUID, ServiceAccount, ServiceAccountUID, PodName, PodUID string
}

// NativeJobPodReceipt is the WAL-confirmed validating CREATE registration.
// The reader must also confirm that this exact Pod persisted in Kubernetes.
type NativeJobPodReceipt struct {
	Query                                NativeJobPodQuery
	Run                                  ActiveRunQuery
	ImageDigest, ManifestDigest          string
	Admission                            PodAttemptCandidate
	ActivationID, AdmissionProfileDigest string
}

type NativeJobPodPostgres struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

func OpenNativeJobPodPostgres(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*NativeJobPodPostgres, error) {
	pool, err := openNativeJobReadPool(ctx, config, wal, nativePodReadAccess)
	if err != nil {
		return nil, err
	}
	return &NativeJobPodPostgres{pool: pool, wal: wal}, nil
}

func (r *NativeJobPodPostgres) Close() { r.pool.Close() }

func (r *NativeJobPodPostgres) ReadAdmittedPod(ctx context.Context, q NativeJobPodQuery) (*NativeJobPodReceipt, error) {
	if r == nil || ctx == nil || ctx.Err() != nil || !ids.IsValid(q.Namespace, "acc") || !jwsv1.ValidApplicationID(q.ServiceAccount) ||
		!jwsv1.ValidJTI(q.NamespaceUID) || !jwsv1.ValidJTI(q.ServiceAccountUID) || !jwsv1.ValidJTI(q.PodUID) ||
		q.NamespaceUID == q.ServiceAccountUID || q.NamespaceUID == q.PodUID || q.ServiceAccountUID == q.PodUID ||
		len(q.PodName) > 253 || !podAttemptName.MatchString(q.PodName) {
		return nil, ErrInvalid
	}
	var result *NativeJobPodReceipt
	err := store.WithWALLocalFlush(ctx, r.pool, r.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := nativePodReadAccess.check(ctx, tx); err != nil {
			return false, err
		}
		first, err := readNativeJobPod(ctx, tx, q)
		if err != nil || first == nil {
			return err == nil, err
		}
		after, err := readNativeJobPod(ctx, tx, q)
		if err != nil || after == nil || *after != *first {
			return false, ErrUnavailable
		}
		result = after
		return true, nativePodReadAccess.check(ctx, tx)
	})
	if err != nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func readNativeJobPod(ctx context.Context, tx pgx.Tx, q NativeJobPodQuery) (*NativeJobPodReceipt, error) {
	const selectPod = `SELECT project_id, environment_id, component_id, run_key, controller_id,
		generation, revision, targets_digest, definition_digest, change_digest, image_digest, manifest_digest, job_name,
		job_uid::text, admission_uid::text, shape_digest, creator_uid, activation_id::text, admission_profile_digest
		FROM iori_job_pod_native.read_admitted_pod($1,$2::text::uuid,$3,$4::text::uuid,$5,$6::text::uuid)`
	result := &NativeJobPodReceipt{Query: q, Admission: PodAttemptCandidate{PodUID: q.PodUID, PodName: q.PodName,
		CreatorName: kubeobserve.NativeJobPodCreator}}
	run, pod := &result.Run, &result.Admission
	scope, pair, key := &run.Gate.Scope, &run.Gate.Pair, &run.Key
	scope.InstallationID, scope.OwnerID, scope.TargetID = "iori-mvp", "native-jobs", "native-jobs"
	scope.Address.AccountID, scope.Address.ApplicationID = q.Namespace, q.ServiceAccount
	run.Slot = Slot{ClusterID: "iori-kind", Namespace: q.Namespace, NamespaceUID: q.NamespaceUID}
	run.Gate.Open = true
	err := tx.QueryRow(ctx, selectPod, q.Namespace, q.NamespaceUID, q.ServiceAccount, q.ServiceAccountUID, q.PodName, q.PodUID).Scan(
		&scope.Address.ProjectID, &scope.Address.EnvironmentID, &key.ComponentID, &key.RunKey, &run.Gate.ControllerID,
		&pair.Generation, &pair.Revision, &pair.TargetsDigest, &run.DefinitionDigest, &run.ChangeDigest, &result.ImageDigest,
		&result.ManifestDigest, &run.Slot.Name, &run.JobUID, &pod.AdmissionUID, &pod.ShapeDigest,
		&pod.CreatorUID, &result.ActivationID, &result.AdmissionProfileDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	key.InstallationID, key.Address = scope.InstallationID, scope.Address
	_, targetDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	if err != nil || !run.Gate.valid() || !key.valid() || !ids.IsValid(scope.Address.ProjectID, "prj") ||
		!jwsv1.ValidEnvironmentID(scope.Address.EnvironmentID) || !ids.IsValid(run.Gate.ControllerID, "sva") ||
		pair.Generation != 1 || pair.Revision <= 0 || pair.TargetsDigest != targetDigest || run.Slot.Name != JobName(*key) ||
		!jwsv1.ValidJTI(run.JobUID) || !jwsv1.ValidJTI(pod.CreatorUID) || !pod.valid(run.JobUID) || !jwsv1.ValidJTI(result.ActivationID) ||
		!digestPattern.MatchString(run.DefinitionDigest) || !digestPattern.MatchString(run.ChangeDigest) ||
		!digestPattern.MatchString(result.ImageDigest) || !digestPattern.MatchString(result.ManifestDigest) ||
		!digestPattern.MatchString(result.AdmissionProfileDigest) {
		return nil, ErrUnavailable
	}
	return result, nil
}
