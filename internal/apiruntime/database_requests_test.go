// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestDatabaseRequestOffersMatchExactEnvironmentAndClass(t *testing.T) {
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj-00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	class := spec.DatabaseClassPostgresSmall
	disabled, err := databaseRequestOffers(nil)
	if err != nil || disabled(address, class) {
		t.Fatalf("an empty offer catalogue enabled an order: %v", err)
	}
	entry := DatabaseRequestOffer{AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, Class: class}
	offers, err := databaseRequestOffers([]DatabaseRequestOffer{entry})
	if err != nil || !offers(address, class) {
		t.Fatalf("the exact installed database offer was rejected: %v", err)
	}
	neighbor := address
	neighbor.EnvironmentID = "ien-00000000000000002"
	if offers(neighbor, class) || offers(address, "other-class") {
		t.Fatal("the offer crossed an Environment or class")
	}
	if _, err := databaseRequestOffers([]DatabaseRequestOffer{entry, entry}); err == nil {
		t.Fatal("duplicate installed offers were accepted")
	}
}
