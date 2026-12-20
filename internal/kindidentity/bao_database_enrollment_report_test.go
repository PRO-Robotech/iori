// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestBaoDatabaseEnrollmentReportConfirmsAroundExactAcknowledgment(t *testing.T) {
	receipt := newBaoDatabaseEnrollmentReportTestReceipt(t)
	digest, err := DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil {
		t.Fatal(err)
	}
	server := sha256.Sum256([]byte("fixture OpenBao server"))
	for _, name := range []string{"current", "replayed nonce", "wrong receipt digest", "wrong issuer", "changed WAL after acknowledgment"} {
		t.Run(name, func(t *testing.T) {
			var confirms, sends int
			confirm := func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
				confirms++
				if ctx.Err() != nil || scope != receipt.Scope || generation != receipt.Generation {
					t.Fatal("confirmation lost the exact enrolled scope")
				}
				now := time.Now().UTC()
				fact := DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: generation, AssignmentID: "target",
					AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3, ObservedAt: now, ValidUntil: now.Add(time.Second)}
				if confirms == 2 && name == "changed WAL after acknowledgment" {
					fact.WALGeneration++
				}
				return fact, nil
			}
			post := func(ctx context.Context, request BaoDatabaseEnrollmentReportRequest) (BaoDatabaseEnrollmentReportResponse, error) {
				sends++
				until, found := ctx.Deadline()
				if confirms != 1 || !request.Valid(time.Now()) || !found || until.After(request.Assignment.ValidUntil) {
					t.Fatal("dispatched an unconfirmed or unbounded receipt")
				}
				fact := request.Assignment
				fact.ObservedAt = time.Now().UTC()
				reply := BaoDatabaseEnrollmentReportResponse{Request: request, Observation: BaoDatabaseEnrollmentReportObservation{
					ReceiptSHA256: digest, OpenBaoServerSPKISHA256: server, IssuerSPKISHA256: baoDatabaseControllerPin(receipt.IssuerSPKI), Assignment: fact}}
				switch name {
				case "replayed nonce":
					reply.Request.Nonce = kindPKITestID(22)
				case "wrong receipt digest":
					reply.Observation.ReceiptSHA256[0] ^= 1
				case "wrong issuer":
					reply.Observation.IssuerSPKISHA256[0] ^= 1
				}
				return reply, nil
			}
			err := sendBaoDatabaseEnrollmentReport(t.Context(), receipt, server, time.Second, confirm, post)
			if sends != 1 || (name == "current" && (err != nil || confirms != 2)) ||
				(name != "current" && !errors.Is(err, dborderowner.ErrUnavailable)) {
				t.Fatalf("send=%d confirms=%d err=%v", sends, confirms, err)
			}
			if name == "changed WAL after acknowledgment" && confirms != 2 {
				t.Fatal("did not check authority after the valid acknowledgment")
			}
		})
	}
}

func TestBaoDatabaseEnrollmentReportAcceptsOnlyCanonicalPublicReceipts(t *testing.T) {
	receipt := newBaoDatabaseEnrollmentReportTestReceipt(t)
	request := BaoDatabaseEnrollmentReportRequest{Version: 1, Nonce: kindPKITestID(17), Receipt: receipt}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var decoded BaoDatabaseEnrollmentReportRequest
	duplicate := bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if !DecodeBaoDatabaseEnrollmentReportPacket(raw, &decoded) || DecodeBaoDatabaseEnrollmentReportPacket(duplicate, &decoded) {
		t.Fatal("report wire did not enforce its exact representation")
	}
	for name, mutate := range map[string]func(*DatabaseEnrollmentReceipt){
		"foreign namespace": func(r *DatabaseEnrollmentReceipt) { r.Namespace += "-foreign" },
		"same mount":        func(r *DatabaseEnrollmentReceipt) { r.BindingAccessor = r.PrimaryAccessor },
		"wrong auth mount":  func(r *DatabaseEnrollmentReceipt) { r.AuthMount = "kubernetes" },
		"wrong prefix":      func(r *DatabaseEnrollmentReceipt) { r.OrderPrefix += "other" },
		"same entity":       func(r *DatabaseEnrollmentReceipt) { r.Identities[1].EntityID = r.Identities[0].EntityID },
		"same key":          func(r *DatabaseEnrollmentReceipt) { r.Identities[1].SPKISHA256 = r.Identities[0].SPKISHA256 },
		"unexpected role":   func(r *DatabaseEnrollmentReceipt) { r.Identities[1].Policy += "-other" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := newBaoDatabaseEnrollmentReportTestReceipt(t)
			mutate(&bad)
			if _, err := DatabaseEnrollmentReceiptSHA256(bad); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatalf("accepted a receipt outside its exact plan: %v", err)
			}
		})
	}
}

func newBaoDatabaseEnrollmentReportTestReceipt(t *testing.T) DatabaseEnrollmentReceipt {
	t.Helper()
	work := newBaoDatabaseControllerTestWork()
	names, err := dbordereffect.DatabaseEnrollmentNames(work.Scope, work.EnrollmentGeneration)
	if err != nil {
		t.Fatal(err)
	}
	var identities []DatabaseEnrollmentIdentity
	for _, suffix := range []string{"", "-auth", "-role", "-policy", "-lookup", "-binding"} {
		name := names.Provisioner + suffix
		pin := sha256.Sum256([]byte(name))
		identities = append(identities, DatabaseEnrollmentIdentity{Role: name, Policy: name, EntityID: name, SPKISHA256: hex.EncodeToString(pin[:])})
	}
	return DatabaseEnrollmentReceipt{Version: 1, Scope: work.Scope, Generation: work.EnrollmentGeneration, Namespace: names.Namespace,
		NamespaceID: "provider-namespace", PrimaryMount: "iori-kv", PrimaryAccessor: "kv_primary", BindingMount: "iori-d5-kv", BindingAccessor: "kv_binding",
		AuthMount: "iori-d5-cert", AuthMountAccessor: "auth_cert_adapter", OrderPrefix: names.OrderPrefix, IssuerSPKI: strings.Repeat("a", 64),
		PlanSHA256: strings.Repeat("b", 64), Identities: identities}
}
