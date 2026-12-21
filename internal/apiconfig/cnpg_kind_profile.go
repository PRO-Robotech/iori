// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// Only the infrastructure controller interprets this installation. Neither
// the API request nor the proxy supplies an object name, token or endpoint.
type cnpgProfileEnrollment struct {
	Kubernetes qualificationKube                        `json:"kubernetes"`
	Migration  *dborderbridge.CNPGMigrationInstallation `json:"migration,omitempty"`
}

type cnpgProfileRequest struct {
	Namespace dbordereffect.NamespaceTarget `json:"namespace"`
	EpochUID  string                        `json:"epochUid"`
	Nonce     string                        `json:"nonce"`
}

// RestrictRuntimeHBA is intentionally excluded from the persisted plan's
// JSON. Carry it explicitly across both authenticated transports.
type cnpgProfilePublication struct {
	Profile            dbordereffect.CNPGOrderPlanProfile `json:"profile"`
	RestrictRuntimeHBA bool                               `json:"restrictRuntimeHba"`
	EpochUID           string                             `json:"epochUid"`
	Nonce              string                             `json:"nonce"`
	ValidUntil         time.Time                          `json:"validUntil"`
}

type readInstalledCNPGProfile func(context.Context, dbordereffect.NamespaceTarget) (dbordereffect.CNPGOrderPlanProfile, time.Time, error)

func (p cnpgProfilePublication) bound(q cnpgProfileRequest, now time.Time) bool {
	return p.RestrictRuntimeHBA && p.Profile.ExporterTLS && p.Profile.Namespace == q.Namespace && p.Nonce == q.Nonce && p.EpochUID == q.EpochUID &&
		jwsv1.ValidJTI(p.Nonce) && jwsv1.ValidJTI(p.EpochUID) && p.Nonce != p.EpochUID &&
		now.Before(p.ValidUntil) && !p.ValidUntil.After(now.Add(cnpgKindGuardRPCBudget))
}

func (a *cnpgFenceController) profileReader(q cnpgProfileRequest) (*dborderbridge.CNPGQualificationProfileReader, error) {
	config := a.profile.Qualification
	if config == nil || !validDatabaseMetadataScope(q.Namespace.Scope) || q.Namespace.Scope.InstallationID != "iori-mvp" ||
		q.EpochUID != a.profile.AuditEpochUID || !jwsv1.ValidJTI(q.Nonce) || q.Nonce == q.EpochUID {
		return nil, dborderowner.ErrDenied
	}
	kube := config.Kubernetes
	if !kube.ManagedQualification || kube.ServerCA == nil || kube.CAFile != "" || kube.TokenFile != "" ||
		kube.Origin != a.profile.APIServer.Origin || kube.ServerSPKISHA256 != a.profile.APIServer.SPKISHA256 ||
		kube.QualifierUID != a.profile.QualifierUID || kube.Namespace != databaseInfrastructureNamespace ||
		kube.ClusterID != "iori-kind" || kube.Timeout.Value() <= 0 || kube.Timeout.Value() > cnpgKindGuardRPCBudget ||
		q.Namespace.Namespace != kube.Namespace || q.Namespace.NamespaceUID != kube.NamespaceUID || q.Namespace.ClusterID != kube.ClusterID {
		return nil, dborderowner.ErrDenied
	}
	kube.CAFile, kube.TokenFile = a.kubeCAFile, a.tokenFile
	cnpg := AssignmentDatabaseCNPG{serverPin: a.kubePin, file: assignmentDatabaseCNPGFile{Kubernetes: kube, Migration: config.Migration}}
	return cnpg.qualificationReader(q.Namespace)
}

func (a *cnpgFenceController) observeProfile(ctx context.Context, q cnpgProfileRequest) (*cnpgProfilePublication, error) {
	reader, err := a.profileReader(q)
	if err != nil {
		return nil, err
	}
	defer reader.CloseIdleConnections()
	// The whole scan, including the final VAP and Namespace read, consumes
	// the observation budget. A slow scan never creates a fresh lease.
	until := time.Now().UTC().Add(cnpgKindGuardRPCBudget)
	read, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	profile, err := reader.Read(read)
	if err != nil || read.Err() != nil || a.lifetime.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if profile.Namespace != q.Namespace || !profile.RestrictRuntimeHBA || !profile.ExporterTLS ||
		profile.MigrationBootstrap != (a.profile.Qualification.Migration != nil) || profile.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" {
		return nil, dborderowner.ErrDenied
	}
	return &cnpgProfilePublication{Profile: profile, RestrictRuntimeHBA: profile.RestrictRuntimeHBA, EpochUID: q.EpochUID, Nonce: q.Nonce, ValidUntil: until}, nil
}

// This read has no claim, dry-run or persisted capture. The central API
// confirms the same audit epoch and verifier TLS identity on either side.
func (a cnpgKindQualificationAuthority) installedProfile(ctx context.Context, peer cnpgGuardStatePeer,
	uri string, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
	var empty cnpgKindQualificationStateResponse
	ns := *request.Profile
	epoch := peer.epoch.Namespace
	if uri != cnpgKindCaptureCaller || !validDatabaseMetadataScope(ns.Scope) || ns.Scope.InstallationID != epoch.InstallationID ||
		ns.ClusterID != epoch.ClusterID || ns.Namespace != epoch.Name || ns.NamespaceUID != epoch.UID {
		return empty, dborderowner.ErrDenied
	}
	q := cnpgProfileRequest{Namespace: ns, EpochUID: a.peers.profile.AuditEpochUID, Nonce: request.Nonce}
	observed, err := a.peers.reconcile(ctx, infrastructureRequest{Operation: controlProfile, Profile: &q})
	if err != nil || observed.Profile == nil || !observed.Profile.bound(q, time.Now()) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return cnpgKindQualificationStateResponse{Nonce: request.Nonce, Profile: observed.Profile}, nil
}

func publishedCNPGProfile(client cnpgKindQualificationCall, epochUID string) readInstalledCNPGProfile {
	return func(ctx context.Context, ns dbordereffect.NamespaceTarget) (dbordereffect.CNPGOrderPlanProfile, time.Time, error) {
		var empty dbordereffect.CNPGOrderPlanProfile
		if client == nil || !validDatabaseMetadataScope(ns.Scope) || !jwsv1.ValidJTI(epochUID) {
			return empty, time.Time{}, dborderowner.ErrDenied
		}
		result, err := client(ctx, cnpgKindQualificationStateRequest{Action: "profile", Profile: &ns})
		if err != nil || ctx.Err() != nil || result.Profile == nil || result.Material != nil || result.Capture != nil || result.Metadata != nil ||
			len(result.Pending) != 0 || !result.Profile.bound(cnpgProfileRequest{Namespace: ns, Nonce: result.Nonce, EpochUID: epochUID}, time.Now()) {
			return empty, time.Time{}, dborderowner.ErrUnavailable
		}
		profile := result.Profile.Profile
		profile.RestrictRuntimeHBA = result.Profile.RestrictRuntimeHBA
		return profile, result.Profile.ValidUntil, nil
	}
}
