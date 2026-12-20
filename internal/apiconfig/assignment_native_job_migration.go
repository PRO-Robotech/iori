// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	installedJobMigrationApprovalKeyFile = installedPublicPinsMount + "/iori-api-migration-approval.ed25519"
	installedJobMigrationProxySPKIFile   = "/var/run/iori/controller/iori-proxy-server.spki.sha256"
)

func openInstalledJobMigrationApprovalReader(transport ownerhttp.Config) (ed25519.PublicKey, *jobplatform.JobMigrationApprovalReader, error) {
	publicKey, err := loadD5LeasePublicKey(installedJobMigrationApprovalKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: native Job migration approval public key is unavailable", jobledger.ErrUnavailable)
	}
	pin, err := databaseProjectedPin(installedJobMigrationProxySPKIFile)
	if err != nil || pin != transport.PeerSPKISHA256 {
		return nil, nil, fmt.Errorf("%w: native Job migration proxy pin is unavailable or has changed", jobledger.ErrUnavailable)
	}
	approvals, err := jobplatform.NewJobMigrationApprovalReader(transport)
	if err != nil {
		return nil, nil, err
	}
	return publicKey, approvals, nil
}

type installedJobMigrationApprovalReader func(context.Context, workloadplans.JobMigrationApprovalTarget) (workloadplans.JobMigrationApprovalEvidence, error)

type installedJobMigrationApproval struct {
	preparation workloadplanapproval.JobMigrationApproval
	target      workloadplans.JobMigrationApprovalTarget
	receipt     dbordereffect.CNPGMigrationApprovalReceipt
	read        installedJobMigrationApprovalReader
}

type installedJobStartApproval struct {
	target    workloadplans.JobMigrationApprovalTarget
	expiresAt time.Time
}

func (a *installedJobStartApproval) deadline(gate jobledger.Gate, key jobledger.Key, definition string) (time.Time, error) {
	if a == nil || a.target.Selection.Gate != gate || a.target.Selection.Key != key || a.target.DefinitionDigest != definition {
		return time.Time{}, jobledger.ErrDenied
	}
	return a.expiresAt, nil
}

func installedJobComponent(query controllertarget.JobPlanQuery) *ioriv1.ComponentSpec {
	components := query.Current.GetSpec().GetComponents()
	if len(components) != 1 || components[0].GetKind() != "job" || components[0].GetComponentId() != query.Key.ComponentID ||
		components[0].GetRunKey() != query.Key.RunKey {
		return nil
	}
	return components[0]
}

func installedJobMigrationTarget(query controllertarget.JobPlanQuery) workloadplans.JobMigrationApprovalTarget {
	return workloadplans.JobMigrationApprovalTarget{Selection: workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key},
		DefinitionDigest: query.DefinitionDigest}
}

func newInstalledJobMigrationApproval(ctx context.Context, expected controllertarget.JobPlanQuery, publicKey ed25519.PublicKey,
	read installedJobMigrationApprovalReader, definitions workloadplanapproval.JobDefinitionReader, database dborderbridge.ReadNativeMigrationDatabaseOrder,
	confirmGate func(context.Context) error,
) (*installedJobMigrationApproval, error) {
	component := installedJobComponent(expected)
	request := component.GetDatabaseMigration()
	if request == nil || request.GetEnvironmentId() == expected.Key.Address.EnvironmentID {
		return nil, jobledger.ErrDenied
	}
	if read == nil || definitions == nil || database == nil || confirmGate == nil {
		return nil, jobledger.ErrUnavailable
	}
	target := installedJobMigrationTarget(expected)
	evidence, err := read(ctx, target)
	if err != nil {
		return nil, err
	}
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(evidence.Selection, evidence.Receipt)
	if err != nil {
		return nil, jobledger.ErrDenied
	}
	approval := receipt.Approval
	image, err := spec.ParseImage(component.GetImage())
	job := dbordereffect.CNPGMigrationJob{Gate: expected.Gate, Key: expected.Key, DefinitionDigest: expected.DefinitionDigest,
		SpecDigest: expected.Current.GetSpecDigest(), ImageDigest: image.Digest}
	orderKey := approval.Target.Database.Order.Key
	dbAddress := expected.Key.Address
	dbAddress.EnvironmentID = request.GetEnvironmentId()
	if err != nil || approval.Target.Job != job || orderKey.RequestID != request.GetRequestId() ||
		approval.Target.Database.RegisteredVersion != request.GetRegisteredVersion() ||
		orderKey.Scope != (dborderowner.Scope{InstallationID: expected.Key.InstallationID, Address: dbAddress}) {
		return nil, jobledger.ErrDenied
	}
	if !time.Now().Before(approval.ExpiresAt) {
		return nil, workloadplans.ErrJobMigrationApprovalExpired
	}
	readState, err := NewAssignmentCNPGMigrationStateReader(func(ctx context.Context, key jobledger.Key) (dbordereffect.CNPGMigrationJob, error) {
		var empty dbordereffect.CNPGMigrationJob
		if key != job.Key {
			return empty, dborderowner.ErrDenied
		}
		current, err := definitions.ReadJobDefinition(ctx, job.Gate, job.Key, job.DefinitionDigest)
		if err != nil {
			return empty, migrationJobReadError(err)
		}
		if current.Gate != job.Gate || current.Key != job.Key || current.DefinitionDigest != job.DefinitionDigest ||
			!proto.Equal(current.Current, expected.Current) || !slices.Equal(current.ProtectedTargets, expected.ProtectedTargets) {
			return empty, dborderowner.ErrDenied
		}
		return job, nil
	}, database)
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	verifier, err := dbordereffect.NewCNPGMigrationVerifier(publicKey, func(ctx context.Context, subject string, key jobledger.Key,
		order dborderowner.EffectOrder, version string,
	) (dbordereffect.CNPGMigrationState, error) {
		var empty dbordereffect.CNPGMigrationState
		if subject != approval.SubjectID || order != approval.Target.Database.Order || version != approval.Target.Database.RegisteredVersion {
			return empty, dborderowner.ErrDenied
		}
		state, err := readState(ctx, subject, key, order, version)
		if err != nil {
			return empty, err
		}
		ctx, cancel := context.WithDeadline(ctx, state.FreshUntil)
		defer cancel()
		if err := confirmGate(ctx); err != nil {
			return empty, migrationJobReadError(err)
		}
		return state, ctx.Err()
	})
	if err != nil {
		return nil, jobledger.ErrUnavailable
	}
	return &installedJobMigrationApproval{target: target, receipt: receipt, read: read,
		preparation: workloadplanapproval.JobMigrationApproval{Selection: evidence.Selection, Receipt: bytes.Clone(evidence.Receipt), Verifier: verifier}}, nil
}

func migrationJobReadError(err error) error {
	if errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale) || errors.Is(err, jobledger.ErrConflict) {
		return dborderowner.ErrDenied
	}
	return dborderowner.ErrUnavailable
}

func (m *installedJobMigrationApproval) confirm(ctx context.Context) error {
	if !time.Now().Before(m.receipt.Approval.ExpiresAt) {
		return workloadplans.ErrJobMigrationApprovalExpired
	}
	evidence, err := m.read(ctx, m.target)
	if err != nil {
		return err
	}
	if evidence.Selection != m.preparation.Selection || !bytes.Equal(evidence.Receipt, m.preparation.Receipt) {
		return jobledger.ErrStale
	}
	if _, err := m.preparation.Verifier.Verify(ctx, m.receipt.Approval, m.receipt.Signature); err != nil {
		if errors.Is(err, dborderowner.ErrUnavailable) {
			return jobledger.ErrUnavailable
		}
		return jobledger.ErrDenied
	}
	return ctx.Err()
}

func activatePreparedNativeJob(ctx context.Context, query controllertarget.JobPlanQuery, namespaceUID string, migration *installedJobMigrationApproval,
	activate func(context.Context, jobeffectapi.NativeActivationQuery) (jobledger.JobActivationReceipt, error),
) (jobledger.JobActivationReceipt, error) {
	var empty jobledger.JobActivationReceipt
	component := installedJobComponent(query)
	if component == nil || (component.GetDatabaseMigration() != nil) != (migration != nil) {
		return empty, jobledger.ErrDenied
	}
	request := jobeffectapi.NativeActivationQuery{Gate: query.Gate, Key: query.Key, NamespaceUID: namespaceUID, DefinitionDigest: query.DefinitionDigest}
	if migration == nil {
		return activate(ctx, request)
	}
	if installedJobMigrationTarget(query) != migration.target {
		return empty, jobledger.ErrStale
	}
	request.MigrationApproval = migration.preparation.Selection
	ctx, cancel := context.WithDeadline(ctx, migration.receipt.Approval.ExpiresAt)
	defer cancel()
	if err := migration.confirm(ctx); err != nil {
		return empty, err
	}
	return activate(ctx, request)
}
