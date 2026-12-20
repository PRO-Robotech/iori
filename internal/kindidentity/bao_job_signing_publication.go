// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
)

// ReconcileNativeJobSigningPublication seals the chart's existing public
// reservation from the auditor's read-only OpenBao record.
func ReconcileNativeJobSigningPublication(ctx context.Context, kubernetesOrigin string) error {
	enabled, err := ConfiguredNativeJobs()
	if err != nil || !enabled {
		return err
	}
	api, err := openPlatformAPIOrigin(kubernetesOrigin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	auditor, closeAudit, err := openPlatformAudit(ctx)
	if err != nil {
		return err
	}
	defer closeAudit()
	return reconcileNativeJobSigningPublication(ctx, api, auditor)
}

func reconcileNativeJobSigningPublication(ctx context.Context, api *kubernetesAPI, auditor platformKubernetesSession) error {
	data, err := readBaoAudit(ctx, auditor, nativeJobPublicPath)
	if err != nil {
		return err
	}
	key, err := bootstrapMaterialValue(data, validNativeJobSigningPublicKey)
	if err != nil {
		return err
	}
	return api.sealPublicTrust(ctx, nativeJobSigningMap, map[string]string{nativeJobSigningPublic: key}, nil)
}
