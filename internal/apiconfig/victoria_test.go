// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestVictoriaTenantUsesFreshPinnedRegistryAndProject(t *testing.T) {
	const uid kubeobserve.UID = "10000000-1234-5234-8234-000000000000"
	const snapshot = `{"version":1,"tenants":{"account-0001/iap-00000000000000001":{"project_id":"project-0001","account_number":41,"project_number":75}},"routes":{},"revoked":{}}`
	address := store.Address{AccountID: "account-0001", ProjectID: "project-0001", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	current := kubeobserve.ObservationRegistryRecord{UID: uid, ResourceVersion: "10", JSON: snapshot}
	var readErr error
	reads := 0
	resolve := resolveVictoriaTenant(uid, func(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
		reads++
		return current, readErr
	})
	tenant, ok, err := resolve(t.Context(), address)
	if err != nil || !ok || tenant != (observationregistry.Tenant{AccountID: 41, ProjectID: 75}) {
		t.Fatalf("reservation = %+v, %t, %v", tenant, ok, err)
	}
	other := address
	other.ProjectID = "project-0002"
	if _, ok, err := resolve(t.Context(), other); ok || !errors.Is(err, observationregistry.ErrConflict) {
		t.Fatal("another project matched the reservation")
	}
	other = address
	other.AccountID = "account-0002"
	if tenant, ok, err := resolve(t.Context(), other); ok || err != nil || tenant != (observationregistry.Tenant{}) {
		t.Fatal("unreserved account received a tenant")
	}
	original := current
	for _, mode := range []string{"read denied", "recreated", "no version", "corrupt", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			current, readErr = original, nil
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "read denied":
				readErr = errors.New("denied")
			case "recreated":
				current.UID = "20000000-1234-4234-8234-000000000000"
			case "no version":
				current.ResourceVersion = ""
			case "corrupt":
				current.JSON = "{}"
			case "cancelled":
				cancel()
			}
			if tenant, ok, err := resolve(ctx, address); ok || err == nil || tenant != (observationregistry.Tenant{}) {
				t.Fatal("unverified read returned a cached reservation")
			}
		})
	}
	if reads != 8 {
		t.Fatalf("registry reads = %d", reads)
	}
}
