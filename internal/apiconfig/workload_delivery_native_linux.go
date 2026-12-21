// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func (r workloadDeliveryTokenReview) validForNative(obs *nativeVaultWorkloadObservation) bool {
	if !exactHTTPSOrigin(r.Issuer) || obs.WorkloadFenceConfigFile != installedWorkloadFenceFile || obs.Kubernetes != (workloadKubernetesReader{}) {
		return false
	}
	if r.LocalController {
		return r.Origin == "" && r.CAFile == "" && r.CredentialFile == ""
	}
	const mount = "/var/run/iori/workload-delivery-owner/"
	return exactHTTPSOrigin(r.Origin) && r.CAFile == mount+"kube-ca.crt" && r.CredentialFile == mount+"kube-token"
}

func (cfg workloadDeliveryOwnerConfiguration) validateNative() error {
	obs := cfg.NativeObservation
	if !exactHTTPSOrigin(cfg.KanameIssuer) || !validMaterialPath(cfg.KanameTokenCAFile) ||
		!workloaddelivery.ValidFederatedAudiences(obs.SubjectTokenAudience, cfg.KanameIssuer, cfg.Kaname.Audience) ||
		cfg.Kaname.Timeout.Value() <= 0 || cfg.Kaname.Timeout.Value() > vaultkv.MaxOperationTime ||
		cfg.Kaname.PortalClientID != "" || len(cfg.Kaname.ServiceAccountClients) != 0 ||
		!cfg.TokenReview.validForNative(obs) {
		return errors.New("native workload delivery requires an installed TokenReview mode, exact issuer and dynamic client admission")
	}
	issuance := cfg.JobIssuance
	// The installed owner uses an explicit :443. Check the same HTTPS
	// syntax as the mTLS transport, keeping the two complete WAL pins equal.
	_, walOriginErr := ioriclient.NormalizeOrigin(obs.WAL.Owner.Origin)
	if (obs.Job == nil) != (issuance == nil) || (issuance != nil && (cfg.InstallationID != "iori-mvp" || cfg.ClusterID != "iori-kind" ||
		!validMaterialPath(issuance.Database.DSNFile) || !validMaterialPath(issuance.Database.CAFile) ||
		issuance.Database.DSNFile == issuance.Database.CAFile ||
		issuance.Database.DSNFile == obs.PlanDatabase.DSNFile || issuance.Database.DSNFile == obs.Job.PodDatabase.DSNFile ||
		issuance.WAL != obs.WAL || walOriginErr != nil || !ownerhttp.ValidPeerURI(issuance.WAL.Owner.PeerURI) ||
		issuance.WAL.Timeout.Value() <= 0 || issuance.WAL.Timeout.Value() > vaultkv.MaxOperationTime)) {
		return errors.New("native Job delivery requires separate issuance and admitted Pod SQL roles on the installed WAL authority")
	}
	if migration := cfg.NativeJobMigration; migration != nil && (cfg.JobIssuance == nil || len(obs.DatabaseMounts) != 1 ||
		!validMaterialPath(migration.CNPGFile) || !migration.validMigrationReaders() || migration.Lease.WAL != obs.WAL ||
		!distinctAssignmentDatabaseFiles(nil, migration.Lease.Database.DSNFile, cfg.JobIssuance.Database.DSNFile,
			obs.PlanDatabase.DSNFile, obs.Job.PodDatabase.DSNFile)) {
		return errors.New("native migration delivery requires the installed database profile and a separate lease writer on the Job WAL authority")
	}
	return cfg.validateRoutes()
}

func (cfg workloadDeliveryOwnerConfiguration) installNative(ctx context.Context, server *http.Server) (func(), error) {
	budget := cfg.Timeout.Value()
	admission, err := cfg.Kaname.load(cfg.KanameIssuer)
	if err != nil {
		return nil, err
	}
	kanameRoots, err := LoadRoots(cfg.KanameTokenCAFile)
	if err != nil {
		return nil, err
	}
	routes, peers, identities, err := cfg.openRoutes(budget)
	if err != nil {
		return nil, err
	}
	identities = append(identities, vaultRouteIdentity{&server.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		vaultRouteIdentity{&admission.TLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth})
	if admission.RevocationTLSConfig != nil {
		identities = append(identities, vaultRouteIdentity{&admission.RevocationTLSConfig.Certificates[0], x509.ExtKeyUsageClientAuth})
	}
	endpoint := cfg.ObservationVault.endpoint(cfg.ObservationVault.KVMount)
	profile := protectedObservationProfile{ID: cfg.ProfileID, Digest: cfg.ProfileDigest, VaultAudience: cfg.Kaname.Audience}
	observation, err := cfg.NativeObservation.open(ctx, cfg.InstallationID, cfg.ClusterID, cfg.KanameIssuer,
		profile, endpoint, budget, peers, identities)
	if err != nil {
		return nil, err
	}
	reviewer, closeReview, err := cfg.openNativeTokenReview(ctx, observation, budget)
	if err != nil {
		observation.close()
		return nil, err
	}
	closeObservation := func() {
		closeReview()
		observation.close()
	}
	tokenConfig := workloadfederation.TokenConfig{Origin: cfg.KanameIssuer, Audience: cfg.Kaname.Audience, RootCAs: kanameRoots, Timeout: budget}
	prepare := workloadfederation.DynamicPrepareConfig{
		InstallationID: cfg.InstallationID, ClusterID: cfg.ClusterID, ProfileTokenAudience: observation.config.SubjectTokenAudience,
		FederationTokenAudience: cfg.KanameIssuer, Reviewer: reviewer, Routes: routes,
		Resolve: func(ctx context.Context, pod workloadfederation.PodBinding, query workloadfederation.ApprovalQuery) (workloadfederation.ResolvedDeploymentDelivery, error) {
			return observation.resolveDelivery(ctx, pod, query, admission, tokenConfig)
		},
	}
	if cfg.JobIssuance != nil {
		issuer, err := OpenNativeJobIssuance(ctx, NativeJobIssuanceConfig{Database: cfg.JobIssuance.Database, WAL: cfg.JobIssuance.WAL, Timeout: cfg.Timeout})
		if err != nil {
			closeObservation()
			return nil, err
		}
		migration, closeMigration, err := cfg.openJobMigration(ctx, observation)
		if err != nil {
			issuer.Close()
			closeObservation()
			return nil, err
		}
		closeDelivery := closeObservation
		closeObservation = func() {
			closeMigration()
			issuer.Close()
			closeDelivery()
		}
		prepare.JobTargetID = "native-jobs"
		prepare.ResolveJob = func(ctx context.Context, pod workloadfederation.PodBinding, query workloadfederation.ApprovalQuery) (workloadfederation.ResolvedJobDelivery, error) {
			var resolved workloadfederation.ResolvedJobDelivery
			read, identity, err := observation.readJob(ctx, pod, query)
			if err != nil {
				return resolved, err
			}
			resolved.Observer, err = read.observer(identity)
			if err != nil {
				return resolved, err
			}
			var closeToken func()
			resolved.Token, closeToken, err = newNativeJobDeliveryToken(admission, tokenConfig, identity)
			resolved.Close = func() {
				resolved.Observer.CloseIdleConnections()
				if closeToken != nil {
					closeToken()
				}
			}
			resolved.Issuance = issuer
			if migration != nil {
				resolved.Migration = migration.ForObserver(resolved.Observer)
			}
			return resolved, err
		}
	}
	server.Handler, err = workloadfederation.NewDynamicPrepareHandler(prepare)
	if err != nil {
		closeObservation()
		return nil, err
	}
	return sync.OnceFunc(closeObservation), nil
}

func (cfg workloadDeliveryOwnerConfiguration) openNativeTokenReview(ctx context.Context, observation *nativeWorkloadObservation,
	budget time.Duration,
) (*workloadfederation.TokenReviewer, func(), error) {
	r := cfg.TokenReview
	facts := observation.workloadFacts
	if facts == nil || r.LocalController != facts.local {
		return nil, nil, errors.New("native TokenReview mode does not match the installed workload observation controller")
	}
	if r.LocalController {
		queue, err := controlpull.Listen(ctx, localTokenReviewSocket)
		if err != nil {
			return nil, nil, err
		}
		release := func() { _ = queue.Close() }
		reviewer, err := workloadfederation.NewLocalTokenReviewer(queue, r.Issuer,
			observation.config.SubjectTokenAudience, cfg.KanameIssuer, budget)
		if err != nil {
			release()
			return nil, nil, err
		}
		return reviewer, release, nil
	}
	roots, err := LoadRoots(r.CAFile)
	if err != nil {
		return nil, nil, err
	}
	credential := effectTokenFile(r.CredentialFile, true)
	if token, err := credential(ctx); err != nil || token == "" {
		return nil, nil, errors.New("could not load the native workload Kubernetes TokenReview credential")
	}
	reviewer, err := workloadfederation.NewTokenReviewer(workloadfederation.TokenReviewConfig{
		Origin: r.Origin, Issuer: r.Issuer, RootCAs: roots, Credential: credential, Timeout: budget,
	})
	if err != nil {
		return nil, nil, err
	}
	return reviewer, func() {}, nil
}

func (cfg workloadDeliveryOwnerConfiguration) openJobMigration(ctx context.Context, observation *nativeWorkloadObservation,
) (*AssignmentCNPGJobMigrationDelivery, func(), error) {
	if cfg.NativeJobMigration == nil {
		return nil, func() {}, nil
	}
	api := proxyIngressAPI(ctx)
	if api == nil || api.migrations != nil {
		return nil, nil, dborderowner.ErrInvalid
	}
	cnpg, err := loadPublishedAssignmentDatabaseCNPG(cfg.NativeJobMigration.CNPGFile)
	if err != nil {
		return nil, nil, err
	}
	migration, release, err := OpenNativeCNPGJobMigrationDelivery(ctx, *cfg.NativeJobMigration, api.wait.migration)
	if err != nil {
		return nil, nil, err
	}
	api.migrations = &cnpgIngressMigrations{
		namespaceUID: cnpg.file.Kubernetes.NamespaceUID,
		read:         migration.config.Journal.ListNetworkIntents,
		lookup:       migration.config.Journal.ReadNetworkIntent,
		check: func(ctx context.Context, intent cnpgMigrationNetworkIntent) error {
			return confirmJobMigrationNetwork(ctx, observation, migration.ConfirmNetwork, intent)
		},
		revoke:    migration.RevokeNetworkLease,
		readLease: migration.config.ReadLease,
	}
	stopJobObservations := migration.startJobObservations(ctx, observation)
	return migration, func() {
		stopJobObservations()
		release()
	}, nil
}

func (o *nativeWorkloadObservation) resolveDelivery(ctx context.Context, pod workloadfederation.PodBinding, query workloadfederation.ApprovalQuery,
	admission access.KanameConfig, tokenConfig workloadfederation.TokenConfig,
) (workloadfederation.ResolvedDeploymentDelivery, error) {
	var result workloadfederation.ResolvedDeploymentDelivery
	read, err := o.resolve(ctx, pod.PodUID)
	if err != nil {
		return result, err
	}
	if read == nil {
		return result, workloadfederation.ErrApprovalDenied
	}
	w := read.witness
	q := w.Candidate.Query
	if pod.Namespace != q.Namespace || pod.ServiceAccount != q.ServiceAccount || pod.ServiceAccountUID != w.ServiceAccountUID ||
		pod.PodName != w.Candidate.PodName || query.ProfileID != q.ProfileID || query.LaunchPlanDigest != q.LaunchPlanDigest {
		return result, workloadfederation.ErrApprovalDenied
	}
	result.Observer, err = read.observer()
	if err != nil {
		return result, err
	}
	result.Close = result.Observer.CloseIdleConnections
	admission.ServiceAccountClients = map[string]string{w.KanameClientID: w.KanameServiceAccountID}
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return result, err
	}
	observer := result.Observer
	result.Close = func() {
		observer.CloseIdleConnections()
		_ = authority.Close()
	}
	result.Token, err = workloadfederation.NewTokenClient(tokenConfig, authority)
	return result, err
}
