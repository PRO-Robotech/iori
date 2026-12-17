// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type nativeApplicationWorkloadReader interface {
	ReadApplicationWorkloads(context.Context, vaultgrant.NativeWorkloadApplication) (vaultgrant.NativeWorkloadPage, error)
	ReadApplicationWorkloadKeys(context.Context, vaultgrant.NativeWorkloadApplication, string) (vaultgrant.NativeWorkloadKeyPage, error)
}

type nativeApplicationWorkloads struct {
	reader  nativeApplicationWorkloadReader
	app     vaultgrant.NativeWorkloadApplication
	subject string
}

func (r nativeApplicationWorkloads) contains(account, project, application string) bool {
	return r.app.AccountID == account && r.app.ProjectID == project && r.app.ApplicationID == application
}

func (r nativeApplicationWorkloads) ReadNativeWorkloads(ctx context.Context, cursor string) (vaultgrant.NativeWorkloadPage, error) {
	if cursor != "" {
		return vaultgrant.NativeWorkloadPage{}, vaultprojection.ErrProjectionUnavailable
	}
	page, err := r.reader.ReadApplicationWorkloads(ctx, r.app)
	if err != nil || page.Candidates == nil || page.NextProjectID != "" {
		return vaultgrant.NativeWorkloadPage{}, vaultprojection.ErrProjectionUnavailable
	}
	for _, app := range page.UnavailableApplications {
		if app != r.app {
			return vaultgrant.NativeWorkloadPage{}, vaultprojection.ErrProjectionUnavailable
		}
	}
	subject := r.subject
	for _, candidate := range page.Candidates {
		id := candidate.Identity
		if subject == "" {
			subject = id.SubjectID
		}
		if subject == "" || id.SubjectID != subject || !r.contains(id.AccountID, id.ProjectID, id.ApplicationID) {
			return vaultgrant.NativeWorkloadPage{}, vaultprojection.ErrProjectionUnavailable
		}
	}
	return page, nil
}

func (r nativeApplicationWorkloads) ReadNativeWorkloadKeys(ctx context.Context, cursor string) (vaultgrant.NativeWorkloadKeyPage, error) {
	page, err := r.reader.ReadApplicationWorkloadKeys(ctx, r.app, cursor)
	if err != nil || page.Entries == nil {
		return vaultgrant.NativeWorkloadKeyPage{}, vaultprojection.ErrProjectionUnavailable
	}
	for _, key := range page.Entries {
		if key.SubjectID != r.subject || !r.contains(key.AccountID, key.ProjectID, key.ApplicationID) {
			return vaultgrant.NativeWorkloadKeyPage{}, vaultprojection.ErrProjectionUnavailable
		}
	}
	return page, nil
}

func (c *vaultProjectionOwnerConfig) discoverNativeApplicationWorkloads(ctx context.Context, reader nativeApplicationWorkloadReader,
	app vaultgrant.NativeWorkloadApplication,
) (nativeWorkloadScan, error) {
	catalog := nativeApplicationWorkloads{reader: reader, app: app}
	actors := c.Vault.SubjectEntityIDs
	scan, err := scanNativeWorkloads(ctx, catalog, c.NativeWorkloads.ClusterID, actors)
	if err != nil || len(scan.candidates) == 0 {
		return nativeWorkloadScan{}, vaultprojection.ErrProjectionUnavailable
	}
	// The catalog and enrollment must agree on the service account and
	// selected key. Neither identity comes from the submitted plan.
	catalog.subject = scan.candidates[0].Identity.SubjectID
	history := &nativeWorkloadKeyHistory{
		reader: catalog, catalog: catalog, memberships: scan.memberships, applicationCursors: []string{},
	}
	current, retired, err := history.load(ctx, scan.clients, actors)
	if err != nil {
		return nativeWorkloadScan{}, err
	}
	c.nativeKeyHistory = history
	c.Vault.workloadClients, c.Vault.retiredWorkloadClients = current, retired
	return scan, nil
}
