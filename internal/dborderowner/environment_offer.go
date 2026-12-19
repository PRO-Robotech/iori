// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
)

// EnvironmentOfferConfig has no workload, publication or data credential.
// Probe checks the installed writer, CNPG and binding provider for a possible
// order. It must work before the first spec has an assignment.
type EnvironmentOfferConfig struct {
	InstallationID   string
	DeclarationPeers []referencemeta.DatabaseOwnerPeer
	CheckSubject     DatabaseSubjectCheck
	Registered       func(context.Context, store.Address, time.Time) (bool, error)
	Ready            func(context.Context) error
	Probe            DatabaseProviderProbe
}

type environmentOffers struct{ config EnvironmentOfferConfig }

func NewEnvironmentOffers(c EnvironmentOfferConfig) (referencemeta.DatabaseOfferAuthority, error) {
	if !jwsv1.ValidID(c.InstallationID) || len(c.DeclarationPeers) == 0 || c.CheckSubject == nil || c.Registered == nil || c.Ready == nil || c.Probe == nil {
		return nil, ErrInvalid
	}
	c.DeclarationPeers = slices.Clone(c.DeclarationPeers)
	return &environmentOffers{config: c}, nil
}

func (o *environmentOffers) CheckDatabaseOffer(ctx context.Context, q referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	var denied referencemeta.DatabaseOfferObservation
	if o == nil || q.InstallationID != o.config.InstallationID || !registrationversion.Valid(q.EnvironmentVersion) {
		return denied, ErrUnavailable
	}
	c := o.config
	p, err := newDatabaseDeclarationIAM(DatabaseDeclarationIAMConfig{
		Scope: Scope{InstallationID: c.InstallationID, Address: q.Address},
		Peers: c.DeclarationPeers, CheckSubject: c.CheckSubject,
	}, true)
	if err != nil {
		return denied, ErrUnavailable
	}
	offer := databaseOffers{policy: p, ready: c.Ready, probe: c.Probe, environment: c.Registered}
	return offer.CheckDatabaseOffer(ctx, q)
}
