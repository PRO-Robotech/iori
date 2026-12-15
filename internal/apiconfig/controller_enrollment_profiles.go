// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type enrolledControllerProfile struct {
	profile      apigrpc.ControllerProfile
	keyExpiresAt time.Time
}

type enrolledControllerProfiles map[string]enrolledControllerProfile

func (profiles enrolledControllerProfiles) ReadControllerProfile(ctx context.Context, peer string) (apigrpc.ControllerProfile, bool, error) {
	if ctx.Err() != nil {
		return apigrpc.ControllerProfile{}, false, access.ErrUnavailable
	}
	enrolled, ok := profiles[peer]
	if !ok || !time.Now().Before(enrolled.keyExpiresAt) {
		return apigrpc.ControllerProfile{}, false, nil
	}
	return enrolled.profile, true, nil
}

// loadEnrolledControllerProfiles derives the two admission bindings from the
// same public enrollment receipts. The private key remains with the controller.
func loadEnrolledControllerProfiles(installation, issuer, audience string, files []string) (apigrpc.ControllerProfileReader, map[string]string, error) {
	if !installationIDPattern.MatchString(installation) || len(files) == 0 || len(files) > maxControllerProfiles {
		return nil, nil, errors.New("controller admission requires a bounded set of enrollment receipts")
	}
	profiles := make(enrolledControllerProfiles, len(files))
	clients := make(map[string]string, len(files))
	for _, file := range files {
		raw, err := readMaterial(file, 8192, false)
		if err != nil {
			return nil, nil, errors.New("could not read a protected controller enrollment receipt")
		}
		receipt, err := kubeobserve.DecodeControllerEnrollmentReceipt(raw)
		clear(raw)
		if err != nil || receipt.InstallationID != installation || receipt.Profile.Issuer != issuer || receipt.Profile.Audience != audience {
			return nil, nil, errors.New("controller enrollment receipt does not match the configured installation or Kaname audience")
		}
		candidate := receipt.Profile
		profile := apigrpc.ControllerProfile{
			PeerURI: candidate.PeerURI, SubjectID: candidate.SubjectID(), ClientID: candidate.ClientID, AccountID: candidate.AccountID,
			DiscoverAssignedProjects: true,
		}
		if _, duplicate := profiles[profile.PeerURI]; duplicate || !profile.Valid() {
			return nil, nil, errors.New("controller enrollment requires an exact unique TLS peer")
		}
		if _, duplicate := clients[profile.ClientID]; duplicate {
			return nil, nil, errors.New("controller enrollment requires an exact unique Kaname client")
		}
		profiles[profile.PeerURI] = enrolledControllerProfile{profile: profile, keyExpiresAt: receipt.KeyExpiresAt}
		clients[profile.ClientID] = candidate.ServiceAccountID
	}
	return profiles, clients, nil
}
