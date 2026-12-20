// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// CNPGOrderPlanInstallerConfig enrolls only public keys and fresh readback.
// The installer needs neither a signing key nor a dry-run credential.
type CNPGOrderPlanInstallerConfig struct {
	Renderer   *CNPGOrderPlanRenderer
	Actor      WriterIdentity
	CaptureKey ed25519.PublicKey
	ReadState  ReadCNPGQualificationState
}

type CNPGOrderPlanInstaller struct{ verifier cnpgQualificationVerifier }

func NewCNPGOrderPlanInstaller(cfg CNPGOrderPlanInstallerConfig) (*CNPGOrderPlanInstaller, error) {
	verifier, err := newCNPGQualificationVerifier(cfg.Renderer, cfg.Actor, cfg.CaptureKey, cfg.ReadState)
	if err != nil {
		return nil, err
	}
	return &CNPGOrderPlanInstaller{verifier}, nil
}

// Ensure installs the exact accepted order. If an earlier invocation saved
// the signed evidence before it could publish the approval, reuse that
// evidence with fresh checks instead of creating a conflicting artifact.
func (i *CNPGOrderPlanInstaller) Ensure(ctx context.Context, order dborderowner.EffectOrder,
	issue func(context.Context, dborderowner.EffectOrder) (CNPGQualifiedOrderApproval, error),
) error {
	if i == nil || issue == nil {
		return dborderowner.ErrInvalid
	}
	if ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	renderer := i.verifier.renderer
	draft, err := renderer.Draft(order)
	if err != nil {
		return err
	}
	path := filepath.Join(renderer.directory, draft.ApprovalFile)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return i.confirmInstalled(ctx, draft)
	}
	result, exists, err := readPendingCNPGQualification(path + ".evidence")
	if err != nil {
		return err
	}
	if !exists {
		result, err = issue(ctx, order)
		if err != nil {
			return err
		}
	}
	if result.Approval.Order != order {
		return dborderowner.ErrDenied
	}
	err = i.install(ctx, result, exists)
	if !errors.Is(err, dborderowner.ErrConflict) || exists {
		return err
	}
	// Another installer may have won the publication race with evidence
	// from a different set of dry runs for the same accepted order.
	if err := i.confirmInstalled(ctx, draft); err == nil {
		return nil
	}
	winner, present, readErr := readPendingCNPGQualification(path + ".evidence")
	if readErr != nil || !present || winner.Approval.Order != order {
		return err
	}
	return i.install(ctx, winner, true)
}

func (i *CNPGOrderPlanInstaller) confirmInstalled(ctx context.Context, draft CNPGOrderPlanDraft) error {
	plan, err := i.verifier.renderer.Load(ctx, draft.Order)
	if err != nil {
		return err
	}
	saved, err := i.verifier.renderer.draftForProfile(draft.Order, "", plan.ProfileDigest)
	if err != nil {
		return err
	}
	current, _, err := i.verifier.currentDraft(ctx, saved)
	if err != nil {
		return err
	}
	if plan.ServerTrust != current.ServerTrust || plan.Migration != current.Migration {
		return dborderowner.ErrDenied
	}
	return nil
}

func readPendingCNPGQualification(path string) (CNPGQualifiedOrderApproval, bool, error) {
	raw, err := trustedfile.Read(path, MaxCNPGQualificationEvidenceSize, true)
	if err == nil {
		defer clear(raw)
		result, err := DecodeCNPGQualifiedOrderApproval(raw)
		return result, true, err
	}
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return CNPGQualifiedOrderApproval{}, false, nil
	}
	return CNPGQualifiedOrderApproval{}, true, dborderowner.ErrUnavailable
}

// Install verifies portable signed qualification evidence against an independent
// current read, publishes the signed evidence, and finally publishes the exact
// renderer approval. Neither file can overwrite a distinct prior result. A
// concurrent order fence still controls the later freeze and native admission.
func (i *CNPGOrderPlanInstaller) Install(ctx context.Context, result CNPGQualifiedOrderApproval) error {
	return i.install(ctx, result, false)
}

func (i *CNPGOrderPlanInstaller) install(ctx context.Context, result CNPGQualifiedOrderApproval, persisted bool) error {
	if i == nil {
		return dborderowner.ErrInvalid
	}
	renderer := i.verifier.renderer
	if !persisted && result.Approval.ProfileDigest != renderer.profileDigest {
		return dborderowner.ErrDenied
	}
	draft, err := renderer.draftForProfile(result.Approval.Order, "", result.Approval.ProfileDigest)
	if err != nil {
		return err
	}
	draft, state, err := i.verifier.currentDraft(ctx, draft)
	if err != nil {
		return err
	}
	if state != result.State {
		return dborderowner.ErrDenied
	}
	derived, err := i.verifier.approvalFromCaptures(draft, result)
	if err != nil {
		return err
	}
	message, err := CNPGOrderPlanApprovalMessage(derived)
	if err != nil {
		return err
	}
	presented, err := CNPGOrderPlanApprovalMessage(result.Approval)
	if err != nil || !bytes.Equal(message, presented) || len(result.ApprovalSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(i.verifier.renderer.approvalKey, message, result.ApprovalSignature) {
		return dborderowner.ErrDenied
	}
	approval, err := EncodeCNPGOrderPlanApproval(derived, result.ApprovalSignature)
	if err != nil {
		return err
	}
	evidence, err := encodeCNPGQualification(result, cnpgQualificationEvidenceLimit)
	if err != nil {
		return err
	}
	directory, err := trustedfile.OpenDirectory(i.verifier.renderer.directory)
	if err != nil || ctx.Err() != nil {
		if directory != nil {
			_ = directory.Close()
		}
		return dborderowner.ErrUnavailable
	}
	defer directory.Close()
	if err := publishCNPGQualificationFile(directory, draft.ApprovalFile+".evidence", evidence); err != nil {
		return err
	}
	after, err := i.verifier.currentState(ctx, draft)
	if err != nil {
		return err
	}
	if after != state {
		return dborderowner.ErrDenied
	}
	if err := publishCNPGQualificationFile(directory, draft.ApprovalFile, approval); err != nil {
		return err
	}
	confirmed, err := i.verifier.currentState(ctx, draft)
	if err != nil {
		return err
	}
	if confirmed != state {
		return dborderowner.ErrDenied
	}
	return nil
}
