// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// CheckPodAdmissionActivation confirms that the installed namespace coverage
// is active and durable before the owner starts serving registration requests.
func (s *Postgres) CheckPodAdmissionActivation(ctx context.Context, scope Scope, slot Slot, activationID, profileDigest string) error {
	if !scope.valid() || !slot.valid() || slot.Namespace != scope.Address.AccountID ||
		!jwsv1.ValidJTI(activationID) || !digestPattern.MatchString(profileDigest) {
		return ErrInvalid
	}
	if !s.podAdmissionVerified {
		return ErrUnavailable
	}
	return s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		const query = `SELECT true FROM iori_job_ledger.pod_admission_activations
			WHERE activation_id = $1::text::uuid AND installation_id = $2 AND cluster_id = $3
			  AND object_namespace = $4 AND namespace_uid = $5 AND profile_digest = $6 AND retired_at IS NULL`
		var active bool
		err := tx.QueryRow(ctx, query, activationID, scope.InstallationID, slot.ClusterID, slot.Namespace, slot.NamespaceUID, profileDigest).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		return err
	})
}

// ReadNativePodAdmission confirms the current installed coverage for the
// exact Namespace lifetime. The controller's ledger role only reads it.
func (s *Postgres) ReadNativePodAdmission(ctx context.Context, namespace, uid string) (*JobActivationReceipt, error) {
	if !ids.IsValid(namespace, "acc") || !jwsv1.ValidJTI(uid) {
		return nil, ErrInvalid
	}
	if s == nil || !s.podAdmissionVerified {
		return nil, ErrUnavailable
	}
	var verified *JobActivationReceipt
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		const query = `SELECT activation_id::text, profile_digest, creator_name, creator_uid::text
			FROM iori_job_ledger.pod_admission_activations
			WHERE installation_id = 'iori-mvp' AND cluster_id = 'iori-kind' AND object_namespace = $1
			AND namespace_uid = $2 AND retired_at IS NULL`
		result := JobActivationReceipt{Admission: kubeobserve.JobAdmissionActivation{InstallationID: "iori-mvp",
			ClusterID: "iori-kind", Namespace: namespace, NamespaceUID: uid}}
		err := tx.QueryRow(ctx, query, namespace, uid).Scan(&result.ID, &result.Admission.ProfileDigest,
			&result.Admission.CreatorName, &result.Admission.CreatorUID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || !jwsv1.ValidJTI(result.ID) || !digestPattern.MatchString(result.Admission.ProfileDigest) ||
			result.Admission.CreatorName != kubeobserve.NativeJobPodCreator || !jwsv1.ValidJTI(result.Admission.CreatorUID) {
			return ErrUnavailable
		}
		verified = &result
		return nil
	})
	if err != nil {
		return nil, err
	}
	return verified, nil
}

// RetainsNativeJobNamespace checks whether Job admission ever admitted this
// Namespace lifetime. Superseding the admission coverage retains its names.
func (s *Postgres) RetainsNativeJobNamespace(ctx context.Context, namespace, uid string) (bool, error) {
	if !ids.IsValid(namespace, "acc") || !jwsv1.ValidJTI(uid) {
		return false, ErrInvalid
	}
	if s == nil || !s.podAdmissionVerified {
		return false, ErrUnavailable
	}
	var retained bool
	err := s.transaction(ctx, pgx.ReadOnly, func(tx pgx.Tx) error {
		const query = `SELECT EXISTS (
			SELECT FROM iori_job_ledger.pod_admission_activations
			WHERE installation_id = 'iori-mvp' AND cluster_id = 'iori-kind' AND object_namespace = $1 AND namespace_uid = $2)`
		return tx.QueryRow(ctx, query, namespace, uid).Scan(&retained)
	})
	return err == nil && retained, err
}
