// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentDatabaseOrderDirectory struct {
	Listen               ControllerListener `json:"listen"`
	PeerURI              string             `json:"peerUri"`
	PeerSPKISHA256       string             `json:"peerSpkiSha256"`
	GuardConfigFile      string             `json:"guardConfigFile"`
	CNPGWebhookName      string             `json:"cnpgWebhookName"`
	KubernetesSPKISHA256 string             `json:"kubernetesSpkiSha256"`
}

func (p assignmentDatabaseOrderDirectory) pins() (peer, kube [sha256.Size]byte, err error) {
	peer, peerErr := ownerFingerprint(p.PeerSPKISHA256)
	kube, kubeErr := ownerFingerprint(p.KubernetesSPKISHA256)
	if !validListenerAddress(p.Listen.Address) || !validMaterialPath(p.Listen.CertificateFile) ||
		!validMaterialPath(p.Listen.KeyFile) || !validMaterialPath(p.Listen.ClientCAFile) ||
		!ownerhttp.ValidPeerURI(p.PeerURI) || !validMaterialPath(p.GuardConfigFile) || p.CNPGWebhookName == "" ||
		peerErr != nil || kubeErr != nil || peer == ([sha256.Size]byte{}) || kube == ([sha256.Size]byte{}) {
		err = errors.New("invalid assignment database order directory configuration")
	}
	return peer, kube, err
}

func (w *loadedAssignmentInstallationWorkload) bindDatabaseDirectoryWriter(cfg assignmentControllerConfig,
	runtime *NativeDatabaseOrderRuntime,
) error {
	profile := cfg.DatabaseOrderDirectory
	if profile == nil {
		if runtime.ProviderProbe != nil {
			return dborderowner.ErrInvalid
		}
		return nil
	}
	if runtime.ProviderProbe == nil || w.databaseWriterSessions == nil {
		return dborderowner.ErrInvalid
	}
	cnpg := &runtime.Owner.CNPG
	_, kubePin, err := profile.pins()
	if err != nil {
		return err
	}
	if cnpg.Guard != nil || (runtime.GuardConfigFile != "" && runtime.GuardConfigFile != profile.GuardConfigFile) ||
		cnpg.Writer.ServerSPKISHA256 != kubePin || cnpg.Observer.WebhookName != profile.CNPGWebhookName {
		return dborderowner.ErrDenied
	}
	runtime.GuardConfigFile = profile.GuardConfigFile
	runtime.activeWriter = &activeDatabaseWriterRegistration{
		sessions: w.databaseWriterSessions, probe: *runtime.ProviderProbe,
		vaultAudience: w.embedded.local.preparation.material.VaultAudience,
	}
	runtime.ProviderProbe = nil
	return nil
}
