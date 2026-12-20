// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/controllertransport"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type databaseQualificationInstallerConfig struct {
	Version                 int                    `json:"version"`
	Timeout                 Duration               `json:"timeout"`
	InstallationID          string                 `json:"installationId"`
	AccountID               string                 `json:"accountId"`
	ProjectID               string                 `json:"projectId"`
	ApplicationID           string                 `json:"applicationId"`
	EnvironmentID           string                 `json:"environmentId"`
	Database                Database               `json:"database"`
	WAL                     WALConfig              `json:"wal"`
	Controller              qualificationControl   `json:"controller"`
	ControllerHomeAccountID string                 `json:"controllerHomeAccountId,omitempty"`
	InstallationWorkload    *qualificationWorkload `json:"installationWorkload,omitempty"`
	Kubernetes              qualificationKube      `json:"kubernetes"`
	ApprovedDirectory       string                 `json:"approvedDirectory"`
	ApprovalKey             string                 `json:"approvalKey"`
	CaptureKey              string                 `json:"captureKey"`
}

type qualificationControl struct {
	ID              string    `json:"id"`
	Connection      ReadOwner `json:"connection"`
	ClientPeerURI   string    `json:"clientPeerUri,omitempty"`
	PrivateAudience string    `json:"privateAudience"`
	BearerFile      string    `json:"bearerFile"`
}

type qualificationWorkload struct {
	TargetID          string   `json:"targetId"`
	ComponentID       string   `json:"componentId"`
	RequiredPlatforms []string `json:"requiredPlatforms"`
}

type qualificationKube struct {
	Origin                      string                                   `json:"origin"`
	CAFile                      string                                   `json:"caFile"`
	ServerSPKISHA256            string                                   `json:"serverSpkiSha256"`
	Timeout                     Duration                                 `json:"timeout"`
	TokenFile                   string                                   `json:"readTokenFile"`
	ClusterID                   string                                   `json:"clusterId"`
	Namespace                   string                                   `json:"namespace"`
	NamespaceUID                string                                   `json:"namespaceUid"`
	QualifierUsername           string                                   `json:"qualifierUsername"`
	QualifierUID                string                                   `json:"qualifierUid"`
	ProfileConfigMap            string                                   `json:"profileConfigMap"`
	ProfileConfigMapUID         string                                   `json:"profileConfigMapUid"`
	GuardName                   string                                   `json:"guardName"`
	ManagedQualification        bool                                     `json:"managedQualification,omitempty"`
	ServerCA                    *dborderbridge.CNPGQualificationServerCA `json:"serverCA,omitempty"`
	LiveWebhookConfig           string                                   `json:"liveWebhookConfig"`
	CNPGValidatingWebhookConfig string                                   `json:"cnpgValidatingWebhookConfig"`
	CNPGMutatingWebhookConfig   string                                   `json:"cnpgMutatingWebhookConfig"`
	OperatorNamespace           string                                   `json:"operatorNamespace"`
	OperatorDeployment          string                                   `json:"operatorDeployment"`
	OperatorContainer           string                                   `json:"operatorContainer"`
}

// InstallCNPGQualificationApproval installs a signed approval using only public
// keys, a dedicated read-only SQL role, and independent live readback ports.
func InstallCNPGQualificationApproval(ctx context.Context, configPath, evidencePath string) error {
	raw, err := readMaterial(configPath, maxConfigSize, false)
	if err != nil {
		return errors.New("cannot read trusted CNPG qualification installer configuration")
	}
	defer clear(raw)
	var cfg databaseQualificationInstallerConfig
	if err := decodeStrictJSON(raw, &cfg, "CNPG qualification installer configuration"); err != nil {
		return err
	}
	if cfg.Version != 1 || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 2*time.Minute ||
		!validMaterialPath(cfg.ApprovedDirectory) || !validMaterialPath(cfg.Controller.BearerFile) ||
		!validMaterialPath(cfg.Kubernetes.TokenFile) || cfg.Controller.BearerFile == cfg.Kubernetes.TokenFile {
		return dborderowner.ErrInvalid
	}
	data, err := readMaterial(evidencePath, dbordereffect.MaxCNPGQualificationEvidenceSize, true)
	if err != nil {
		return errors.New("cannot read the signed CNPG qualification artifact")
	}
	defer clear(data)
	evidence, err := dbordereffect.DecodeCNPGQualifiedOrderApproval(data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	return cfg.install(ctx, evidence)
}

func (cfg databaseQualificationInstallerConfig) install(ctx context.Context, evidence dbordereffect.CNPGQualifiedOrderApproval) error {
	scope := dborderowner.Scope{InstallationID: cfg.InstallationID, Address: store.Address{
		AccountID: cfg.AccountID, ProjectID: cfg.ProjectID, ApplicationID: cfg.ApplicationID, EnvironmentID: cfg.EnvironmentID,
	}}
	controllerAccount, workload, err := cfg.controllerBinding(scope)
	if err != nil {
		return err
	}
	kube := cfg.Kubernetes
	ns := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: kube.ClusterID, Namespace: kube.Namespace, NamespaceUID: kube.NamespaceUID}
	if evidence.Approval.Order.Key.Scope != scope || evidence.State.Accepted.Key.Scope != scope ||
		evidence.State.Current.Key.Scope != scope || evidence.State.Namespace != ns {
		return dborderowner.ErrDenied
	}
	actor := dbordereffect.WriterIdentity{Username: kube.QualifierUsername, UID: kube.QualifierUID}
	approval, err := decodeProofKey(cfg.ApprovalKey)
	if err != nil {
		return dborderowner.ErrInvalid
	}
	capture, err := decodeProofKey(cfg.CaptureKey)
	if err != nil || approval.Equal(capture) {
		return dborderowner.ErrInvalid
	}
	var serverPin [sha256.Size]byte
	if decoded, err := hex.Decode(serverPin[:], []byte(kube.ServerSPKISHA256)); err != nil ||
		decoded != len(serverPin) || hex.EncodeToString(serverPin[:]) != kube.ServerSPKISHA256 {
		return dborderowner.ErrInvalid
	}
	profiles, err := dborderbridge.NewCNPGQualificationProfileReader(dborderbridge.CNPGQualificationProfileConfig{
		Origin: kube.Origin, CAFile: kube.CAFile, ServerSPKISHA256: serverPin, Timeout: kube.Timeout.Value(),
		Credentials: effectTokenFile(kube.TokenFile, true), Namespace: ns, Actor: actor,
		ProfileConfigMap: kube.ProfileConfigMap, ProfileConfigMapUID: kube.ProfileConfigMapUID,
		GuardName: kube.GuardName, LiveWebhookConfig: kube.LiveWebhookConfig, Managed: kube.ManagedQualification,
		CNPGValidatingWebhookConfig: kube.CNPGValidatingWebhookConfig, CNPGMutatingWebhookConfig: kube.CNPGMutatingWebhookConfig,
		OperatorNamespace: kube.OperatorNamespace, OperatorDeployment: kube.OperatorDeployment, OperatorContainer: kube.OperatorContainer,
	})
	if err != nil {
		return err
	}
	control, err := loadWorkloadOwnerTransport(cfg.Controller.Connection, 5*time.Second, cfg.Controller.Connection.PeerURI, cfg.WAL.Owner.PeerURI)
	if err != nil {
		return err
	}
	walPeer, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(),
		control.PeerURI, control.ClientCertificate.Leaf.URIs[0].String(), cfg.WAL.Owner.PeerURI)
	if err != nil {
		return err
	}
	if control.PeerURI == walPeer.PeerURI ||
		control.ClientCertificate.Leaf.URIs[0].String() == walPeer.ClientCertificate.Leaf.URIs[0].String() ||
		bytes.Equal(control.ClientCertificate.Leaf.RawSubjectPublicKeyInfo, walPeer.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
		return dborderowner.ErrInvalid
	}
	target, err := cfg.Controller.openTarget(ctx, control, controllerAccount)
	if err != nil {
		return err
	}
	defer target.Close()
	wal, err := walauthority.New(walauthority.Config{InstallationID: scope.InstallationID, Profile: cfg.WAL.Profile, Origin: walPeer.Origin, PeerURI: walPeer.PeerURI,
		ClientCertificate: walPeer.ClientCertificate, RootCAs: walPeer.RootCAs, Timeout: walPeer.Timeout})
	if err != nil {
		return err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return err
	}
	state, err := dborderbridge.OpenCNPGQualificationState(ctx, database, wal, dborderbridge.CNPGQualificationStateConfig{
		Namespace: ns, ControllerID: cfg.Controller.ID, ControllerHomeAccountID: cfg.ControllerHomeAccountID,
		InstallationWorkload: workload, Targets: target, ReadProfile: profiles.Read,
		ReadServerTLSSecretUID: profiles.ReadServerTLSSecretUID,
	})
	if err != nil {
		return err
	}
	defer state.Close()
	profile, err := profiles.Read(ctx)
	if err != nil {
		return err
	}
	renderer, err := dbordereffect.NewCNPGOrderPlanRenderer(dbordereffect.CNPGOrderPlanConfig{
		Profile: profile, ApprovedDirectory: cfg.ApprovedDirectory, ApprovalKey: approval,
	})
	if err != nil {
		return err
	}
	installer, err := dbordereffect.NewCNPGOrderPlanInstaller(dbordereffect.CNPGOrderPlanInstallerConfig{
		Renderer: renderer, Actor: actor, CaptureKey: capture, ReadState: state.Read,
	})
	if err != nil {
		return err
	}
	return installer.Install(ctx, evidence)
}

func (cfg databaseQualificationInstallerConfig) controllerBinding(scope dborderowner.Scope) (string, dborderbridge.InstallationWorkloadTarget, error) {
	var target dborderbridge.InstallationWorkloadTarget
	address := scope.Address
	if !jwsv1.ValidID(scope.InstallationID) || !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return "", target, dborderowner.ErrInvalid
	}
	home, workload := cfg.ControllerHomeAccountID, cfg.InstallationWorkload
	if home == "" && workload == nil {
		return address.AccountID, target, nil
	}
	if !jwsv1.ValidID(home) || home == address.AccountID || workload == nil || !ownerhttp.ValidPeerURI(cfg.Controller.ClientPeerURI) {
		return "", target, dborderowner.ErrInvalid
	}
	return home, dborderbridge.InstallationWorkloadTarget{
		TargetID: workload.TargetID, ComponentID: workload.ComponentID, RequiredPlatforms: workload.RequiredPlatforms,
	}, nil
}

func (cfg qualificationControl) openTarget(ctx context.Context, control ownerhttp.Config, accountID string) (*controllertarget.Client, error) {
	if cfg.ClientPeerURI != "" && !ownerhttp.MatchesPeerURI(control.ClientCertificate.Leaf, cfg.ClientPeerURI) {
		return nil, dborderowner.ErrDenied
	}
	credential := effectTokenFile(cfg.BearerFile, false)
	candidate, err := controllertransport.NewCredentialCandidateReader(cfg.ID, accountID, cfg.PrivateAudience, credential)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	// Refuse mismatched material before opening the registry. The RPC checks the
	// current file again and Iori authenticates the original bearer and mTLS peer.
	if _, err := candidate(ctx); err != nil {
		if status.Code(err) == codes.Unauthenticated {
			return nil, dborderowner.ErrDenied
		}
		return nil, dborderowner.ErrUnavailable
	}
	return controllertarget.Open(controllertarget.Config{
		Origin: control.Origin, PeerURI: control.PeerURI, ControllerID: cfg.ID, AccountID: accountID, PrivateAudience: cfg.PrivateAudience,
		RootCAs: control.RootCAs, ClientCertificate: control.ClientCertificate, Timeout: control.Timeout, Credential: credential,
	})
}
