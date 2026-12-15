// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
)

const (
	maxControllerProfilesFileSize = 256 << 10
	maxControllerProfiles         = 512
)

type controllerProfilesDocument struct {
	Version        int                         `json:"version"`
	InstallationID string                      `json:"installationId"`
	Profiles       []apigrpc.ControllerProfile `json:"profiles"`
}

type fileControllerProfiles struct {
	installationID string
	path           string
}

// LoadControllerProfiles verifies the installation's trusted profile file at
// startup. The returned reader opens and verifies the current file on each call.
func LoadControllerProfiles(installationID, path string) (apigrpc.ControllerProfileReader, error) {
	if !installationIDPattern.MatchString(installationID) {
		return nil, errors.New("invalid installationId for controller profiles")
	}
	if !validMaterialPath(path) {
		return nil, errors.New("controller profiles require a canonical absolute file path")
	}
	reader := &fileControllerProfiles{installationID: installationID, path: path}
	if _, err := reader.load(); err != nil {
		return nil, err
	}
	return reader, nil
}

func (r *fileControllerProfiles) ReadControllerProfile(ctx context.Context, peer string) (apigrpc.ControllerProfile, bool, error) {
	if ctx.Err() != nil {
		return apigrpc.ControllerProfile{}, false, access.ErrUnavailable
	}
	profiles, err := r.load()
	if err != nil || ctx.Err() != nil {
		return apigrpc.ControllerProfile{}, false, access.ErrUnavailable
	}
	profile, found := profiles[peer]
	return profile, found, nil
}

func (r *fileControllerProfiles) load() (map[string]apigrpc.ControllerProfile, error) {
	raw, err := readMaterial(r.path, maxControllerProfilesFileSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted controller profiles")
	}
	defer clear(raw)

	var document controllerProfilesDocument
	if err := decodeStrictJSON(raw, &document, "controller profiles"); err != nil {
		return nil, err
	}
	if document.Version != 1 {
		return nil, errors.New("controller profiles require version 1")
	}
	if document.InstallationID != r.installationID {
		return nil, errors.New("controller profiles require the configured installationId")
	}
	if document.Profiles == nil || len(document.Profiles) > maxControllerProfiles {
		return nil, fmt.Errorf("controller profiles require a profiles array with at most %d entries", maxControllerProfiles)
	}
	profiles := make(map[string]apigrpc.ControllerProfile, len(document.Profiles))
	var installationSubject string
	for index, profile := range document.Profiles {
		if !profile.Valid() {
			return nil, fmt.Errorf("controller profiles entry %d has an invalid controller binding", index)
		}
		if _, exists := profiles[profile.PeerURI]; exists {
			return nil, fmt.Errorf("controller profiles entry %d has a duplicate peerUri", index)
		}
		if profile.InstallationProjects {
			if installationSubject != "" {
				return nil, errors.New("controller profiles allow only one installation Project discovery identity")
			}
			installationSubject = profile.SubjectID
		}
		profiles[profile.PeerURI] = profile
	}
	for _, profile := range profiles {
		if profile.SubjectID == installationSubject && !profile.InstallationProjects {
			return nil, errors.New("the installation controller subject requires a unique peer and client profile")
		}
	}
	return profiles, nil
}
