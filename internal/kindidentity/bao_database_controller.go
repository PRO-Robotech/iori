// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type baoDatabaseEnrollmentResolver func(context.Context, DatabaseEnrollmentConfirmation) (DatabaseEnrollmentDesired, error)

func (p baoDatabaseControllerProfile) reconcile(ctx context.Context, kind kindPKIProfile, cursor *string) error {
	transport, err := p.Directory.transport()
	if err != nil {
		return errors.New("OpenBao database controller directory credentials unavailable")
	}
	source, err := NewBaoDatabaseControllerWorkClient(p.InstallationID, transport, cursor)
	if err != nil {
		return errBaoDatabaseControllerProfile
	}
	confirm, err := NewBaoDatabaseEnrollmentConfirmationClient(p.InstallationID, transport)
	if err != nil {
		return errBaoDatabaseControllerProfile
	}
	return reconcileBaoDatabaseControllerWork(ctx, p.InstallationID, source, confirm, p.resolveEnrollment,
		func(ctx context.Context, initial DatabaseEnrollmentConfirmation, desired DatabaseEnrollmentDesired, keys []dborderowner.Key) error {
			return p.reconcileEnrollment(ctx, kind, transport, confirm, initial, desired, keys)
		})
}

// Confirm the candidate before resolving enrollment material or opening any
// write authority for the scope.
func reconcileBaoDatabaseControllerWork(ctx context.Context, installation string, source BaoDatabaseControllerWorkSource,
	confirm BaoDatabaseEnrollmentConfirmationSource, resolve baoDatabaseEnrollmentResolver,
	execute func(context.Context, DatabaseEnrollmentConfirmation, DatabaseEnrollmentDesired, []dborderowner.Key) error,
) error {
	work, err := source(ctx)
	if err != nil {
		return errors.New("OpenBao database controller work unavailable")
	}
	if work == nil {
		return nil
	}
	if !work.Valid(installation) {
		return dborderowner.ErrDenied
	}
	started := time.Now()
	initial, err := confirm(ctx, work.Scope, work.EnrollmentGeneration)
	if err != nil || ctx.Err() != nil || !initial.valid(work.Scope, work.EnrollmentGeneration, started, time.Now()) {
		return errors.New("OpenBao database enrollment authority unconfirmed")
	}
	read, cancel := context.WithDeadline(ctx, initial.ValidUntil)
	desired, err := resolve(read, initial)
	valid := checkDatabaseEnrollmentDeadline(read, initial.ValidUntil) == nil
	cancel()
	if !valid || err != nil || desired.Scope != initial.Scope || desired.Generation != initial.EnrollmentGeneration {
		return errors.New("OpenBao database enrollment plan unavailable")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return execute(ctx, initial, desired, work.PublicationKeys)
}

func (p baoDatabaseControllerProfile) reconcileEnrollment(ctx context.Context, kind kindPKIProfile, transport ownerhttp.Config,
	confirm BaoDatabaseEnrollmentConfirmationSource, initial DatabaseEnrollmentConfirmation, desired DatabaseEnrollmentDesired, keys []dborderowner.Key,
) error {
	anchors, err := projectedPlatformTrust(time.Now(), kind, func(name string) ([]byte, error) {
		return readProjected(filepath.Join(consumerCATrustDir, name))
	})
	if err != nil {
		return errors.New("OpenBao database controller trust projections unavailable")
	}
	tokens, err := openDatabasePlatformTokens()
	if err != nil {
		return err
	}
	defer tokens.Close()
	setup := DatabaseEnrollmentReconcileConfig{OpenBaoOrigin: platformLoginOrigin, TLSCA: []byte(anchors[consumerCAServingAnchor]),
		Anchors: anchors, ServerSPKISHA256: p.serverPin,
		Confirm: func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
			if scope != desired.Scope || generation != desired.Generation {
				return DatabaseEnrollmentConfirmation{}, dborderowner.ErrDenied
			}
			fact, err := confirm(ctx, scope, generation)
			if err != nil || !fact.sameAssignment(initial) {
				return DatabaseEnrollmentConfirmation{}, dborderowner.ErrUnavailable
			}
			return fact, nil
		}}
	receipt, err := p.installEnrollment(ctx, &setup, tokens, desired)
	if err != nil {
		return err
	}
	report, err := newBaoDatabaseEnrollmentSubmissionClient(receipt.Scope, transport, p.serverPin, setup.Confirm)
	if err != nil || report(ctx, receipt) != nil {
		return errors.New("OpenBao database enrollment witness submission unavailable")
	}
	if len(keys) == 0 {
		return nil
	}
	if p.CertManagerUID == "" || p.DataReaderUID == "" {
		return errors.New("OpenBao database publication Kubernetes identities unavailable")
	}
	return p.reconcilePublications(ctx, setup, transport, tokens, initial, receipt, keys)
}

func (p baoDatabaseControllerProfile) installEnrollment(ctx context.Context, setup *DatabaseEnrollmentReconcileConfig,
	tokens *BaoDatabaseEnrollmentTokenSource, desired DatabaseEnrollmentDesired,
) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	if p.EnrollmentVersion == DatabaseEnrollmentKubernetesVersion {
		jwt, err := tokens.ForKubernetesEnrollment(*setup, desired.Scope, desired.Generation)
		if err != nil {
			return none, errors.New("OpenBao database Kubernetes delegation plan unavailable")
		}
		setup.KubernetesJWT = jwt
		receipt, err := ReconcileBaoDatabaseKubernetesEnrollment(ctx, *setup, desired.Scope, desired.Generation)
		if err != nil {
			return none, errors.New("OpenBao database Kubernetes enrollment unconfirmed")
		}
		return receipt, nil
	}
	jwt, err := tokens.ForEnrollment(*setup, desired)
	if err != nil {
		return none, errors.New("OpenBao database enrollment delegation plan unavailable")
	}
	setup.KubernetesJWT = jwt
	if err := IssueBaoDatabaseEnrollmentDelegation(ctx, *setup, desired); err != nil {
		return none, errors.New("OpenBao database enrollment delegation unconfirmed")
	}
	receipt, err := ReconcileBaoDatabaseEnrollment(ctx, *setup, desired)
	if err != nil {
		return none, errors.New("OpenBao database environment enrollment unconfirmed")
	}
	return receipt, nil
}

func (p baoDatabaseControllerProfile) reconcilePublications(ctx context.Context, setup DatabaseEnrollmentReconcileConfig, transport ownerhttp.Config,
	tokens *BaoDatabaseEnrollmentTokenSource, assignment DatabaseEnrollmentConfirmation, enrollment DatabaseEnrollmentReceipt, keys []dborderowner.Key,
) error {
	confirm, err := NewBaoDatabasePublicationConfirmationClient(enrollment.Scope, transport)
	if err != nil {
		return errBaoDatabaseControllerProfile
	}
	activate, err := NewBaoDatabasePublicationActivationClient(enrollment.Scope, transport)
	if err != nil {
		return errBaoDatabaseControllerProfile
	}
	var initial DatabaseInitialBindingConfirmationSource
	if enrollment.Version == DatabaseEnrollmentKubernetesVersion {
		source, err := NewBaoDatabaseInitialBindingClient(enrollment, transport, setup.ServerSPKISHA256, setup.OpenBaoOrigin, p.VaultPathPrefix)
		if err != nil {
			return errBaoDatabaseControllerProfile
		}
		initial = func(ctx context.Context, key dborderowner.Key) (DatabaseInitialBindingConfirmation, error) {
			fact, err := source(ctx, key)
			if err != nil || !fact.Assignment.sameAssignment(assignment) {
				return DatabaseInitialBindingConfirmation{}, dborderowner.ErrUnavailable
			}
			return fact, nil
		}
	}
	var failure error
	for _, key := range keys {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := p.reconcilePublication(ctx, setup, tokens, enrollment, key, initial, confirm, activate)
		if err != nil && (failure == nil || errors.Is(failure, ErrBaoDatabaseCertificatePending)) {
			failure = err
		}
	}
	return failure
}

func (p baoDatabaseControllerProfile) reconcilePublication(ctx context.Context, setup DatabaseEnrollmentReconcileConfig,
	tokens *BaoDatabaseEnrollmentTokenSource, enrollment DatabaseEnrollmentReceipt, key dborderowner.Key,
	beforePublication DatabaseInitialBindingConfirmationSource,
	confirm func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error),
	activate func(context.Context, BaoDatabasePublicationReceipt) error,
) error {
	initial, err := confirm(ctx, key)
	if err != nil && beforePublication != nil && enrollment.Version == DatabaseEnrollmentKubernetesVersion {
		// Absence of a publication is not permission to provision the first
		// write. This route independently verifies the pinned order twice,
		// including the absence of a concurrent publication at each boundary.
		_, err := ReconcileBaoDatabaseInitialBinding(ctx, DatabaseInitialBindingReconcileConfig{
			OpenBaoOrigin: setup.OpenBaoOrigin, VaultPathPrefix: p.VaultPathPrefix,
			TLSCA: setup.TLSCA, ServerSPKISHA256: setup.ServerSPKISHA256, Tokens: tokens, Confirm: beforePublication,
		}, key)
		if err != nil {
			return errors.New("OpenBao database initial binding unconfirmed")
		}
		// The writer still has to publish the verified KV version. Data PKI
		// and activation require a later observation of that publication.
		return nil
	}
	if err != nil || !p.matchesPublicationEnrollment(initial, enrollment, key) {
		return errors.New("OpenBao database publication confirmation unavailable")
	}
	var authority databaseDataPKIRootAuthorization
	var kubernetesCA []byte
	if enrollment.Version == DatabaseEnrollmentKubernetesVersion {
		kubernetesCA, err = readProjected(caPath)
	} else {
		authority, err = databaseControllerPKIAuthority(ctx, setup, tokens, initial.Assignment.ValidUntil)
	}
	if err != nil {
		return errors.New("OpenBao database publication authenticator authority unconfirmed")
	}
	certificate := BaoDatabaseCertificateControllerConfig{KubernetesCAFile: caPath, KubernetesTokenFile: tokenPath,
		PodName: tokens.pod.Name, PodUID: tokens.pod.UID, CertManagerUID: p.CertManagerUID, DataReaderUID: p.DataReaderUID,
		D5IssuerID: authority.IssuerID, KubernetesAccessor: authority.KubernetesAccessor,
		OpenBaoTLSCA: setup.TLSCA, Anchors: setup.Anchors, ServerSPKISHA256: p.serverPin,
		Confirm: func(ctx context.Context, asked dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
			if key != asked {
				return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrDenied
			}
			if len(kubernetesCA) != 0 && p.Kubernetes != nil {
				uid, err := p.Kubernetes.dataReaderUID(ctx)
				if err != nil || uid != p.DataReaderUID {
					return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
				}
			}
			fact, err := confirm(ctx, asked)
			if err != nil || fact.Publication != initial.Publication || fact.ServerSPKISHA256 != initial.ServerSPKISHA256 ||
				!fact.Assignment.sameAssignment(initial.Assignment) {
				return BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
			}
			return fact, nil
		}}
	config := BaoDatabasePublicationConfig{Scope: enrollment.Scope, OpenBaoOrigin: setup.OpenBaoOrigin,
		VaultPathPrefix: p.VaultPathPrefix, Certificate: certificate, Tokens: tokens, KubernetesCA: kubernetesCA}
	receipt, err := ReconcileBaoDatabasePublication(ctx, config, initial.Publication)
	if errors.Is(err, ErrBaoDatabaseCertificatePending) {
		return ErrBaoDatabaseCertificatePending
	}
	if err != nil {
		return errors.New("OpenBao database publication enrollment unconfirmed")
	}
	if err := activate(ctx, receipt); err != nil {
		if errors.Is(err, ErrBaoDatabasePublicationActivationPending) {
			return err
		}
		return errors.New("OpenBao database publication activation unconfirmed")
	}
	return nil
}

func (p baoDatabaseControllerProfile) matchesPublicationEnrollment(fact BaoDatabaseDataPKIConfirmation,
	enrollment DatabaseEnrollmentReceipt, key dborderowner.Key,
) bool {
	publication := fact.Publication
	pin := databaseidentity.OpenBaoEnrollment{Generation: enrollment.Generation,
		NamespaceID: enrollment.NamespaceID, MountAccessor: enrollment.BindingAccessor}
	version := 1
	if p.EnrollmentVersion == DatabaseEnrollmentKubernetesVersion {
		version = DatabaseEnrollmentKubernetesVersion
	}
	return enrollment.Version == version && pin.Valid() && enrollment.Scope == key.Scope && publication.Key == key &&
		fact.Assignment.Scope == key.Scope && fact.Assignment.EnrollmentGeneration == enrollment.Generation &&
		publication.Enrollment == pin && publication.Vault.Origin == platformLoginOrigin && publication.Vault.Namespace == enrollment.Namespace &&
		publication.Vault.KVMount == enrollment.BindingMount && fact.ServerSPKISHA256 == p.serverPin &&
		publication.Binding.Reference.Path == p.VaultPathPrefix+"/"+publication.Binding.SourceID
}

func databaseControllerPKIAuthority(ctx context.Context, setup DatabaseEnrollmentReconcileConfig,
	tokens *BaoDatabaseEnrollmentTokenSource, until time.Time,
) (databaseDataPKIRootAuthorization, error) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	reader := FoundationRole{Name: DatabaseDataPKIReaderRole}
	jwt, deadline, err := tokens.enrollmentCredential(ctx, DatabaseDataPKIReaderTokenPath, reader.Audience(), until)
	if err != nil {
		return databaseDataPKIRootAuthorization{}, err
	}
	bao, err := newDatabaseEnrollmentBao(ctx, setup)
	if err != nil {
		return databaseDataPKIRootAuthorization{}, err
	}
	defer bao.http.CloseIdleConnections()
	return bao.verifyDatabasePlatformReader(ctx, setup.Anchors, jwt, deadline)
}
