// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const localTokenReviewSocket = "/run/iori/wal-control/review/api.sock"

type localTokenReviewProfile struct {
	Issuer               string `json:"issuer"`
	SubjectTokenAudience string `json:"subjectTokenAudience"`
	KanameIssuer         string `json:"kanameIssuer"`
}

func (p localTokenReviewProfile) valid() bool {
	return exactHTTPSOrigin(p.Issuer) && exactHTTPSOrigin(p.KanameIssuer) &&
		workloaddelivery.ValidSubjectTokenAudience(p.SubjectTokenAudience) && p.SubjectTokenAudience != p.KanameIssuer
}

func (p localTokenReviewProfile) run(ctx context.Context, genesis genesisConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.valid() || genesis.AssignmentController || !validMaterialPath(genesis.CAFile) || !validMaterialPath(genesis.TokenFile) {
		return errors.New("invalid local Kubernetes TokenReview profile")
	}
	roots, err := LoadRoots(genesis.CAFile)
	if err != nil {
		return errors.New("could not load the local Kubernetes TokenReview CA")
	}
	credential := effectTokenFile(genesis.TokenFile, true)
	if token, err := credential(ctx); err != nil || token == "" {
		return errors.New("could not load the local Kubernetes TokenReview credential")
	}
	reviewer, err := workloadfederation.NewTokenReviewer(workloadfederation.TokenReviewConfig{
		Origin: genesis.Origin, Issuer: p.Issuer, RootCAs: roots, Credential: credential, Timeout: vaultkv.MaxOperationTime,
	})
	if err != nil {
		return err
	}
	worker, err := reviewer.LocalHandler(p.SubjectTokenAudience, p.KanameIssuer)
	if err != nil {
		return err
	}
	return controlpull.Run(ctx, localTokenReviewSocket, 8, worker)
}
