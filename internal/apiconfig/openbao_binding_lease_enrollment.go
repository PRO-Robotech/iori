// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type openBaoBindingLeaseEnrollmentConfiguration struct {
	Version         int       `json:"version"`
	InstallationID  string    `json:"installationId"`
	Action          string    `json:"action"`
	Generation      string    `json:"generation"`
	Signer          string    `json:"signer,omitempty"`
	EnrollmentsFile string    `json:"enrollmentsFile,omitempty"`
	Database        Database  `json:"database"`
	WAL             WALConfig `json:"wal"`
}

// ManageOpenBaoBindingLease performs one durable installation transition.
// The caller holds the distinct manager credential. The command never
// configures the provider or reads a secret from OpenBao.
func ManageOpenBaoBindingLease(ctx context.Context, path string) (time.Time, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return time.Time{}, errors.New("could not read OpenBao binding enrollment configuration")
	}
	defer clear(raw)
	var cfg openBaoBindingLeaseEnrollmentConfiguration
	if err := decodeStrictJSON(raw, &cfg, "OpenBao binding enrollment configuration"); err != nil {
		return time.Time{}, err
	}
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) || !jwsv1.ValidJTI(cfg.Generation) {
		return time.Time{}, errors.New("invalid OpenBao binding enrollment installation or generation")
	}
	var enrollments []dborderowner.OpenBaoBindingFenceRequest
	switch cfg.Action {
	case "activate":
		data, err := readMaterial(cfg.EnrollmentsFile, maxConfigSize, false)
		if err != nil {
			return time.Time{}, errors.New("could not read OpenBao binding enrollments")
		}
		defer clear(data)
		if cfg.Signer == "" || json.Unmarshal(data, &enrollments) != nil || len(enrollments) == 0 || len(enrollments) > 128 {
			return time.Time{}, errors.New("invalid OpenBao binding enrollments")
		}
		marshaled, err := json.Marshal(enrollments)
		if err != nil {
			return time.Time{}, errors.New("invalid OpenBao binding enrollments")
		}
		input, inputErr := jcs.Transform(data)
		canonical, canonicalErr := jcs.Transform(marshaled)
		if inputErr != nil || canonicalErr != nil || !bytes.Equal(input, canonical) {
			return time.Time{}, errors.New("OpenBao binding enrollments differ from the exact request schema")
		}
		for _, enrollment := range enrollments {
			if enrollment.Enrollment.Enrollment.Read.Scope.InstallationID != cfg.InstallationID {
				return time.Time{}, errors.New("OpenBao binding enrollment belongs to a different installation")
			}
		}
	case "drain", "retire":
		if cfg.EnrollmentsFile != "" || cfg.Signer != "" {
			return time.Time{}, errors.New("drain and retire require only the existing generation")
		}
	default:
		return time.Time{}, errors.New("expected activate, drain, or retire for OpenBao binding enrollment")
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return time.Time{}, err
	}
	walTLS, err := (ReferenceOwner{Owner: cfg.WAL.Owner, Timeout: cfg.WAL.Timeout}).load()
	if err != nil {
		return time.Time{}, err
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile,
		Origin: walTLS.Origin, PeerURI: walTLS.PeerURI, ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout})
	if err != nil {
		return time.Time{}, err
	}
	timeout := 8 * time.Second
	if cfg.Action == "retire" {
		timeout += dborderowner.OpenBaoBindingRetirementHold
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	manager, err := dborderowner.OpenOpenBaoBindingLeaseManager(ctx, database, wal)
	if err != nil {
		return time.Time{}, err
	}
	defer manager.Close()
	switch cfg.Action {
	case "activate":
		return time.Time{}, manager.Activate(ctx, cfg.Generation, cfg.Signer, enrollments)
	case "drain":
		return manager.Drain(ctx, cfg.Generation)
	default:
		return time.Time{}, manager.Retire(ctx, cfg.Generation)
	}
}
