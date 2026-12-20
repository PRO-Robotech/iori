// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const qualificationCaptureTargetURI = "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture"

// The audit authority can capture qualification requests on its existing
// reader listener. The issuer never receives this proof key or dry-run token.
type databaseQualificationCaptureEnrollment struct {
	CNPGFile           string                                     `json:"cnpgFile"`
	ControllerID       string                                     `json:"controllerId"`
	HomeAccountID      string                                     `json:"homeAccountId"`
	VaultAudience      string                                     `json:"vaultAudience"`
	VaultProfileDigest string                                     `json:"vaultProfileDigest"`
	Workload           qualificationWorkload                      `json:"workload"`
	Target             AssignmentDatabaseQualificationEndpoint    `json:"target"`
	WAL                WALConfig                                  `json:"wal"`
	Read               AssignmentDatabaseQualificationReadProfile `json:"read"`
	Caller             qualificationPeerFile                      `json:"caller"`
	CaptureSeedFile    string                                     `json:"captureSeedFile"`
	DryRunTokenFile    string                                     `json:"dryRunTokenFile"`
}

func (p databaseQualificationCaptureEnrollment) mount(server *http.Server, audit *cnpgAuditCutAuthority, auditFile string,
	caller AssignmentDatabaseQualificationPeer,
) error {
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return err
	}
	epoch := audit.epoch
	if cnpg.file.Kubernetes.Origin != epoch.APIServer.Origin || cnpg.serverPin != epoch.APIServer.SPKISHA256 ||
		cnpg.file.Kubernetes.NamespaceUID != epoch.Namespace.NamespaceUID || cnpg.file.WebhookName != audit.webhookName ||
		epoch.Namespace.Namespace != databaseInfrastructureNamespace ||
		!distinctAssignmentDatabaseFiles([]string{p.CNPGFile, auditFile}, p.DryRunTokenFile, p.CaptureSeedFile) {
		return dborderowner.ErrDenied
	}
	read, err := p.readConfig(cnpg, epoch.Namespace.Scope.InstallationID, epoch.Namespace.ClusterID, caller)
	if err != nil {
		return err
	}
	cutKey := audit.signingKey.Public().(ed25519.PublicKey)
	if cutKey.Equal(read.CapturePublicKey) || cutKey.Equal(cnpg.approvalKey) {
		return dborderowner.ErrDenied
	}
	handler, err := OpenAssignmentDatabaseQualificationCapture(AssignmentDatabaseQualificationCaptureConfig{
		Read: read, Caller: caller, CaptureSeedFile: p.CaptureSeedFile, DryRunTokenFile: p.DryRunTokenFile,
		ReadAudit: audit.qualificationAudit(auditFile, cutKey),
	})
	if err != nil {
		return err
	}
	return mountQualificationAuthority(server, AssignmentDatabaseQualificationCapturePath, caller, handler)
}

func (p databaseQualificationCaptureEnrollment) readConfig(cnpg *AssignmentDatabaseCNPG, installation, cluster string,
	caller AssignmentDatabaseQualificationPeer,
) (AssignmentDatabaseQualificationReadConfig, error) {
	var none AssignmentDatabaseQualificationReadConfig
	target, err := p.Target.load(p.Read.Timeout.Value())
	if err != nil {
		return none, err
	}
	walPeer, walIdentity, err := loadControllerEndpoint(p.WAL.Owner, p.WAL.Timeout.Value())
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	if !ownerhttp.MatchesPeerURI(target.ClientCertificate.Leaf, qualificationCaptureTargetURI) ||
		caller.URI == qualificationCaptureTargetURI || walIdentity.ClientURI == caller.URI ||
		ownerhttp.MatchesPeerURI(target.ClientCertificate.Leaf, walIdentity.ClientURI) ||
		sha256.Sum256(target.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 ||
		sha256.Sum256(walPeer.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 ||
		bytes.Equal(target.ClientCertificate.Leaf.RawSubjectPublicKeyInfo, walPeer.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
		return none, dborderowner.ErrDenied
	}
	readTarget, err := vaultgrant.NewDatabaseTargetClient(target, installation, p.VaultProfileDigest, p.Workload.TargetID)
	if err != nil {
		return none, err
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: installation, Profile: p.WAL.Profile,
		Origin: walPeer.Origin, PeerURI: walPeer.PeerURI, ClientCertificate: walPeer.ClientCertificate,
		RootCAs: walPeer.RootCAs, Timeout: walPeer.Timeout})
	if err != nil {
		return none, err
	}
	registry := dborderbridge.InstallationRegistry{
		InstallationID: installation, ControllerID: p.ControllerID, HomeAccountID: p.HomeAccountID,
		ClusterID: cluster, VaultAudience: p.VaultAudience,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: p.Workload.TargetID, ComponentID: p.Workload.ComponentID,
			RequiredPlatforms: p.Workload.RequiredPlatforms},
	}
	read, err := p.Read.load(cnpg, registry, wal)
	if err != nil {
		return none, err
	}
	read.ReadTarget = func(ctx context.Context, scope dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		if scope.InstallationID != installation {
			return nil, dborderowner.ErrDenied
		}
		result, err := readTarget.ReadDatabaseTarget(ctx, scope.Address)
		if errors.Is(err, vaultgrant.ErrWorkloadTargetWithdrawn) {
			return nil, dborderowner.ErrDenied
		}
		return result, err
	}
	return read, nil
}

// Use the same native coverage and lifecycle barrier as CREATE cuts, without
// opening the external CREATE reader to qualification selectors.
func (a *cnpgAuditCutAuthority) qualificationAudit(path string, key ed25519.PublicKey) dbordereffect.ReadCNPGQualificationAudit {
	return func(ctx context.Context, q dbordereffect.CNPGQualificationAuditQuery) (dbordereffect.CNPGQualificationAuditBatch, error) {
		source, err := dbordereffect.NewCNPGNativeAuditSource(dbordereffect.CNPGNativeAuditSourceConfig{
			APIServer: a.epoch.APIServer, Namespace: q.Target.NamespaceTarget, Path: path,
			CutPublicKey: key, ReadCut: a.readQualificationCut,
		})
		if err != nil {
			return dbordereffect.CNPGQualificationAuditBatch{}, err
		}
		return source.ReadQualificationAudit(ctx, q)
	}
}

func (a *cnpgAuditCutAuthority) readQualificationCut(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery,
) (dbordereffect.CNPGNativeAuditCut, []byte, error) {
	var none dbordereffect.CNPGNativeAuditCut
	if !a.coverage.AllowsQualificationCutRequest(query) {
		return none, nil, dborderowner.ErrDenied
	}
	// The protected capture handler has bounded the request by its caller's
	// certificate and its own deadline. The challenged lifecycle peer is separate.
	data, err := a.requestCut(ctx, query, func(time.Time) bool { return ctx.Err() == nil })
	if err != nil {
		return none, nil, err
	}
	var response assignmentDatabaseAuditResponse
	if !decodeDatabaseOwnerPacket(data, &response) || response.Version != 1 || response.Cut.Query != query {
		return none, nil, dborderowner.ErrDenied
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(response.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return none, nil, dborderowner.ErrDenied
	}
	return response.Cut, signature, nil
}
