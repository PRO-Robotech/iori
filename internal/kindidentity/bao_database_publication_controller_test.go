// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestBaoDatabasePublicationConfirmedPair(t *testing.T) {
	ctx := t.Context()
	f := newDatabaseDataCertificateFixture(t)
	cfg, desired := databaseDataEnrollmentFixture(f.publication.Vault.Origin)
	p := f.publication
	desired.Publication = p
	desired.CertificatePEM = kindPKIPublicPEM(f.leaf)
	desired.CertificateSPKISHA256 = sha256.Sum256(f.leaf.RawSubjectPublicKeyInfo)
	var changed func(*BaoDatabaseDataPKIConfirmation)
	var reads int
	c := BaoDatabasePublicationConfig{Scope: cfg.Scope, OpenBaoOrigin: cfg.OpenBaoOrigin, VaultPathPrefix: cfg.VaultPathPrefix,
		Certificate: BaoDatabaseCertificateControllerConfig{ServerSPKISHA256: cfg.ServerSPKISHA256, Anchors: f.anchors,
			Confirm: func(_ context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
				reads++
				if key != p.Key {
					t.Fatal("wrong publication queried")
				}
				fact := BaoDatabaseDataPKIConfirmation{Publication: p, Assignment: databaseDataEnrollmentFact(cfg, desired).Assignment,
					ServerSPKISHA256: cfg.ServerSPKISHA256}
				fact.Assignment.WorkloadServiceAccountID = "sva0123456789abcdefg"
				fact.Assignment.WorkloadClientID = "soc0123456789abcdefg"
				fact.Assignment.WriterSessionID = kindPKITestID(31)
				if changed != nil {
					changed(&fact)
				}
				return fact, nil
			}}}
	a, err := beginDatabasePublication(ctx, c, p)
	if err != nil {
		t.Fatal(err)
	}
	if reads != 1 || a.pin.Enrollment.Enrollment.Read.Path != strings.Replace(p.Binding.Reference.Path, "/data/", "/subkeys/", 1) {
		t.Fatal("initial order and metadata pin are inconsistent")
	}
	if _, err := confirmDatabaseBindingEnrollment(ctx, a.metadata, a.pin); err != nil {
		t.Fatal(err)
	}
	issued := desired
	data := a.dataConfig(func(context.Context) (DatabaseDataEnrollmentDesired, error) { return issued, nil })
	entry := f.entry
	entry.EntityID = kindPKITestID(25) + "." + p.Enrollment.NamespaceID
	entry.AliasID = kindPKITestID(26) + "." + p.Enrollment.NamespaceID
	entry.AuthMountAccessor = "auth_cert_fixture"
	entry.TokenTTL = dborderowner.OpenBaoDatabaseDataMaxTokenTTL
	entry.PolicyVersion = 1
	r, err := a.receipt(ctx, data, desired, entry)
	if err != nil {
		t.Fatal(err)
	}
	if reads != 3 || r.Key != p.Key || r.Metadata != a.pin || r.Data.Pin.Enrollment != entry || r.Data.Pin.Path != p.Binding.Reference.Path ||
		r.Data.Pin.Role != f.certificate.Spec.CommonName || r.Metadata.ServerSPKISHA256 != r.Data.Pin.ServerSPKISHA256 ||
		r.Assignment.ObservedAt.Before(a.assignment.ObservedAt) || !r.Assignment.sameAssignment(a.assignment) {
		t.Fatal("receipt does not describe the same confirmed publication on both sides")
	}
	raw, err := json.Marshal(r)
	if err != nil || bytes.Contains(raw, []byte("-----BEGIN")) || bytes.Contains(raw, []byte("postgresql://")) {
		t.Fatal("receipt must contain only public pins")
	}
	assertClosed := func(t *testing.T) {
		t.Helper()
		if got, err := a.receipt(ctx, data, desired, entry); err == nil || got != (BaoDatabasePublicationReceipt{}) {
			t.Fatalf("returned an unconfirmed pair: %v", err)
		}
	}
	for name, change := range map[string]func(*BaoDatabaseDataPKIConfirmation){
		"assignment": func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.AssignmentID = "other" },
		"generation": func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.AssignmentGeneration++ },
		"workload account": func(f *BaoDatabaseDataPKIConfirmation) {
			f.Assignment.WorkloadServiceAccountID = "sva0123456789abcdefh"
		},
		"workload client": func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.WorkloadClientID = "soc0123456789abcdefh" },
		"writer session":  func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.WriterSessionID = kindPKITestID(32) },
		"revision":        func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.AssignmentRevision++ },
		"WAL":             func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.WALGeneration++ },
		"endpoint":        func(f *BaoDatabaseDataPKIConfirmation) { f.ServerSPKISHA256[0] ^= 1 },
		"publication":     func(f *BaoDatabaseDataPKIConfirmation) { f.Publication.SourceDigest += "a" },
		"stale":           func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.ObservedAt = time.Now().Add(-time.Second) },
		"expired":         func(f *BaoDatabaseDataPKIConfirmation) { f.Assignment.ValidUntil = time.Now() },
	} {
		t.Run(name, func(t *testing.T) {
			changed = change
			if _, err := confirmDatabaseDataPKI(ctx, a.pki, p); err == nil {
				t.Error("PKI accepted drift")
			}
			if _, err := confirmDatabaseBindingEnrollment(ctx, a.metadata, a.pin); err == nil {
				t.Error("metadata accepted drift")
			}
			if _, err := a.certificate.Confirm(ctx, p.Key); err == nil {
				t.Error("certificate accepted drift")
			}
			assertClosed(t)
		})
	}
	for _, missing := range []string{"service account", "client"} {
		changed = func(f *BaoDatabaseDataPKIConfirmation) {
			if missing == "service account" {
				f.Assignment.WorkloadServiceAccountID = ""
			} else {
				f.Assignment.WorkloadClientID = ""
			}
		}
		if _, err := beginDatabasePublication(ctx, c, p); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("accepted missing workload %s: %v", missing, err)
		}
	}
	changed = nil
	second, _ := f.issue(t, func(c *x509.Certificate) { c.SerialNumber = big.NewInt(9) })
	issued.CertificatePEM = kindPKIPublicPEM(second)
	if sha256.Sum256(second.RawSubjectPublicKeyInfo) != desired.CertificateSPKISHA256 || bytes.Equal(second.Raw, f.leaf.Raw) {
		t.Fatal("fixture must reissue for the same key")
	}
	assertClosed(t)
	issued = desired
	issued.Publication.AttemptID = kindPKITestID(40)
	assertClosed(t)
	issued = desired
	entry.CertificateSHA256[0] ^= 1
	assertClosed(t)
	entry.CertificateSHA256[0] ^= 1
	data = a.dataConfig(func(context.Context) (DatabaseDataEnrollmentDesired, error) {
		return DatabaseDataEnrollmentDesired{}, ErrBaoDatabaseCertificatePending
	})
	if got, err := a.receipt(ctx, data, desired, entry); err == nil || got != (BaoDatabasePublicationReceipt{}) {
		t.Fatal("pending certificate must produce no receipt")
	}
	count := reads
	c.VaultPathPrefix += "/other"
	if _, err := beginDatabasePublication(ctx, c, p); !errors.Is(err, dborderowner.ErrInvalid) || reads != count {
		t.Fatal("cross-prefix lookup reached the provider")
	}
	if _, err := ReconcileBaoDatabasePublication(ctx, c, p); !errors.Is(err, dborderowner.ErrInvalid) || reads != count {
		t.Fatal("missing Pod binding reached the provider")
	}
}

func TestBaoDatabasePublicationReconfirmsExpiredObservationBetweenPhases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		p := newDatabaseDataCertificateFixture(t).publication
		cfg, desired := databaseDataEnrollmentFixture(p.Vault.Origin)
		desired.Publication = p
		var previous BaoDatabaseDataPKIConfirmation
		replay := false
		reads := 0
		config := BaoDatabasePublicationConfig{Scope: p.Key.Scope, OpenBaoOrigin: p.Vault.Origin, VaultPathPrefix: cfg.VaultPathPrefix,
			Certificate: BaoDatabaseCertificateControllerConfig{ServerSPKISHA256: cfg.ServerSPKISHA256,
				Confirm: func(ctx context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
					reads++
					if ctx.Err() != nil || key != p.Key {
						t.Fatal("wrong order or stale reconciliation context")
					}
					if replay {
						return previous, nil
					}
					fact := databaseDataEnrollmentFact(cfg, desired).Assignment
					fact.WorkloadServiceAccountID = "sva0123456789abcdefg"
					fact.WorkloadClientID = "soc0123456789abcdefg"
					fact.ValidUntil = fact.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime)
					previous = BaoDatabaseDataPKIConfirmation{Publication: p, Assignment: fact, ServerSPKISHA256: cfg.ServerSPKISHA256}
					return previous, nil
				}}}
		a, err := beginDatabasePublication(ctx, config, p)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(dborderowner.DatabaseProviderProbeLifetime + time.Second)
		replay = true
		if _, err := confirmDatabaseBindingEnrollment(ctx, a.metadata, a.pin); err == nil {
			t.Fatal("expired metadata confirmation accepted")
		}
		replay = false
		fresh, err := confirmDatabaseBindingEnrollment(ctx, a.metadata, a.pin)
		if err != nil || reads != 3 || !fresh.sameAssignment(a.assignment) || !fresh.ObservedAt.After(a.assignment.ValidUntil) ||
			fresh.ValidUntil != previous.Assignment.ValidUntil {
			t.Fatalf("the next phase needs a new, unextended confirmation of the same assignment: %v", err)
		}
	})
}
