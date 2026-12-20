// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const databaseFoundationAuditLifetime = 15 * time.Second

// BaoDatabaseFoundationAuditWitness is a fresh observation from the platform
// auditor. The authenticated platform report binds it to a receipt, its
// OpenBao server and the exact SQL/WAL assignment. It carries no credentials.
type BaoDatabaseFoundationAuditWitness struct {
	ReportNonce             string            `json:"reportNonce"`
	DeviceID                string            `json:"deviceId"`
	Namespace               string            `json:"namespace"`
	NamespaceID             string            `json:"namespaceId"`
	BindingMount            string            `json:"bindingMount"`
	BindingAccessor         string            `json:"bindingAccessor"`
	ReceiptSHA256           [sha256.Size]byte `json:"receiptSha256"`
	OpenBaoServerSPKISHA256 [sha256.Size]byte `json:"openBaoServerSpkiSha256"`
	AssignmentSHA256        [sha256.Size]byte `json:"assignmentSha256"`
	ObservedAt              time.Time         `json:"observedAt"`
	Available               bool              `json:"available"`
}

type BaoDatabaseFoundationAuditSource func(context.Context, dbordereffect.OpenBaoProviderEnrollmentQuery,
	[sha256.Size]byte, DatabaseEnrollmentConfirmation,
) (BaoDatabaseFoundationAuditWitness, error)

func (w BaoDatabaseFoundationAuditWitness) ValidUntil() time.Time {
	if !w.Available || w.ObservedAt.IsZero() {
		return time.Time{}
	}
	return w.ObservedAt.Add(databaseFoundationAuditLifetime)
}

func (w BaoDatabaseFoundationAuditWitness) ValidForProvider(query dbordereffect.OpenBaoProviderEnrollmentQuery,
	digest [sha256.Size]byte, assignment DatabaseEnrollmentConfirmation, now time.Time,
) bool {
	return w.Available && jwsv1.ValidJTI(w.ReportNonce) && w.DeviceID == databaseBindingAuditDevice && w.DeviceID == query.Audit.DeviceID &&
		query.Class == spec.DatabaseClassPostgresSmall && w.Namespace == query.Audit.Vault.Namespace && w.NamespaceID == query.Audit.NamespaceID &&
		w.BindingMount == query.Audit.Vault.KVMount && w.BindingAccessor == query.Audit.MountAccessor &&
		w.matches(digest, query.ServerSPKI, assignment) && assignment.Scope == query.Scope && assignment.EnrollmentGeneration == query.Generation &&
		!now.Before(w.ObservedAt) && now.Before(w.ValidUntil())
}

// ValidForEnrollmentReadback joins a submitted audit witness to the receipt
// reconstructed independently by the installed controller.
func (w BaoDatabaseFoundationAuditWitness) ValidForEnrollmentReadback(receipt DatabaseEnrollmentReceipt, digest, server [sha256.Size]byte,
	assignment DatabaseEnrollmentConfirmation, now time.Time,
) bool {
	return w.Available && jwsv1.ValidJTI(w.ReportNonce) && w.DeviceID == databaseBindingAuditDevice &&
		w.Namespace == receipt.Namespace && w.NamespaceID == receipt.NamespaceID &&
		w.BindingMount == receipt.BindingMount && w.BindingAccessor == receipt.BindingAccessor &&
		w.matches(digest, server, assignment) && assignment.Scope == receipt.Scope && assignment.EnrollmentGeneration == receipt.Generation &&
		!now.Before(w.ObservedAt) && now.Before(w.ValidUntil()) && now.Before(assignment.ValidUntil)
}

func (w BaoDatabaseFoundationAuditWitness) MatchesCurrentAssignment(server [sha256.Size]byte,
	assignment DatabaseEnrollmentConfirmation, now time.Time,
) bool {
	return w.Available && w.DeviceID == databaseBindingAuditDevice && w.matches(w.ReceiptSHA256, server, assignment) &&
		!now.Before(w.ObservedAt) && now.Before(w.ValidUntil()) && now.Before(assignment.ValidUntil)
}

func (w BaoDatabaseFoundationAuditWitness) validForReport(request BaoDatabaseEnrollmentReportRequest, digest [sha256.Size]byte,
	now time.Time,
) bool {
	return w.ReportNonce == request.Nonce && w.DeviceID == databaseBindingAuditDevice &&
		w.Namespace == request.Receipt.Namespace && w.NamespaceID == request.Receipt.NamespaceID &&
		w.BindingMount == request.Receipt.BindingMount && w.BindingAccessor == request.Receipt.BindingAccessor &&
		w.matches(digest, request.OpenBaoServerSPKISHA256, request.Assignment) &&
		!w.ObservedAt.Before(request.Assignment.ObservedAt) && !now.Before(w.ObservedAt) &&
		now.Before(w.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime))
}

func (w BaoDatabaseFoundationAuditWitness) matches(digest, server [sha256.Size]byte, assignment DatabaseEnrollmentConfirmation) bool {
	var zero [sha256.Size]byte
	assignmentSHA := databaseFoundationAuditAssignmentSHA256(assignment)
	return digest != zero && server != zero && assignmentSHA != zero && w.ReceiptSHA256 == digest &&
		w.OpenBaoServerSPKISHA256 == server && w.AssignmentSHA256 == assignmentSHA
}

func databaseFoundationAuditAssignmentSHA256(assignment DatabaseEnrollmentConfirmation) [sha256.Size]byte {
	assignment.ObservedAt, assignment.ValidUntil = time.Time{}, time.Time{}
	raw, err := json.Marshal(assignment)
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(append([]byte("iori/database/openbao/foundation-audit-assignment/v2\x00"), raw...))
}

func observeDatabaseFoundationAudit(ctx context.Context, request BaoDatabaseEnrollmentReportRequest) BaoDatabaseFoundationAuditWitness {
	started := time.Now().UTC()
	auditor, closeAudit, err := openPlatformAudit(ctx)
	if err != nil {
		digest, digestErr := DatabaseEnrollmentReceiptSHA256(request.Receipt)
		if digestErr != nil {
			return BaoDatabaseFoundationAuditWitness{}
		}
		return databaseFoundationAuditWitness(request, digest, started, false)
	}
	defer closeAudit()
	writer := newPlatformFoundationRoleWriter(databaseKindPKIProfile)
	return readDatabaseFoundationAuditWitness(ctx, auditor, writer, databaseBindingAuditFile, request)
}

func readDatabaseFoundationAuditWitness(ctx context.Context, auditor platformKubernetesSession, writer foundationRoleCreator, file string,
	request BaoDatabaseEnrollmentReportRequest,
) BaoDatabaseFoundationAuditWitness {
	started := time.Now().UTC()
	digest, err := DatabaseEnrollmentReceiptSHA256(request.Receipt)
	if err != nil {
		return BaoDatabaseFoundationAuditWitness{}
	}
	read := func(path string) (map[string]any, error) { return readBaoAudit(ctx, auditor, path) }
	available := verifyPinnedDatabaseBindingAudit(read, file) == nil &&
		reconcileDatabaseBindingAuditHashRole(ctx, auditor, writer) == nil &&
		reconcileDatabaseCurrentAuditRole(ctx, auditor, writer) == nil
	return databaseFoundationAuditWitness(request, digest, started, available)
}

func databaseFoundationAuditWitness(request BaoDatabaseEnrollmentReportRequest, digest [sha256.Size]byte,
	started time.Time, available bool,
) BaoDatabaseFoundationAuditWitness {
	return BaoDatabaseFoundationAuditWitness{
		ReportNonce: request.Nonce, DeviceID: databaseBindingAuditDevice, ReceiptSHA256: digest,
		Namespace: request.Receipt.Namespace, NamespaceID: request.Receipt.NamespaceID,
		BindingMount: request.Receipt.BindingMount, BindingAccessor: request.Receipt.BindingAccessor,
		OpenBaoServerSPKISHA256: request.OpenBaoServerSPKISHA256, AssignmentSHA256: databaseFoundationAuditAssignmentSHA256(request.Assignment),
		ObservedAt: started, Available: available,
	}
}
