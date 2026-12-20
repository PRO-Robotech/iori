// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	identityCluster      = "cluster-a"
	identityAccount      = "account-a"
	identityApplication  = "iap-00000000000000001"
	identityApplicationB = "iap-00000000000000002"
	identityNamespaces   = "/api/v1/namespaces"
	identityNamespace    = identityNamespaces + "/" + identityAccount
	identityAccounts     = identityNamespace + "/serviceaccounts"
	identityServiceA     = identityAccounts + "/" + identityApplication
	identityServiceB     = identityAccounts + "/" + identityApplicationB
	identityWriter       = "system:serviceaccount:iori:identity-provisioner"
	identityWriterUID    = "writer-uid"
)

func TestWorkloadIdentityProvisionResumesAndSharesNamespace(t *testing.T) {
	f := newIdentityProvisionFixture(t)
	for _, application := range []string{identityApplication, identityApplication, identityApplicationB} {
		p := f.provisioner(t, WorkloadIdentityCreateAudit{})
		got, err := p.Ensure(t.Context(), identityQuery(application), allowIdentityProvision)
		if want := identityReceipt(application); err != nil || got != want {
			t.Fatalf("Ensure(%q) = %+v, %v, want %+v", application, got, err, want)
		}
	}
	ns, sa := f.postCounts()
	if ns != 1 || sa != 2 {
		t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
	}
}

func TestWorkloadIdentityReadConfirmedRequiresAdmittedCurrentLifetimes(t *testing.T) {
	f, query := preparedIdentityFixture(t)
	p := f.provisioner(t, WorkloadIdentityCreateAudit{})
	want := identityReceipt(identityApplication)
	witnessAvailable := true
	p.readWitness = func(_ context.Context, prepared PreparedWorkloadCreate) (UID, error) {
		if !witnessAvailable {
			return "", ErrWorkloadIdentityUnconfirmed
		}
		if prepared.Key.Kind == "Namespace" {
			return want.NamespaceUID, nil
		}
		return want.ServiceAccountUID, nil
	}
	read := func(application string) (ProfileIdentityQuery, error) {
		return p.ReadConfirmed(t.Context(), identityAccount, application)
	}
	if got, err := read(identityApplication); got != (ProfileIdentityQuery{}) || !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
		t.Fatalf("unrecorded read = %+v, %v", got, err)
	}
	if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != want || err != nil {
		t.Fatalf("fixture provisioning = %+v, %v", got, err)
	}
	if got, err := read(identityApplication); got != want || err != nil {
		t.Fatalf("confirmed read = %+v, %v, want %+v", got, err, want)
	}
	if got, err := read(identityApplicationB); got != (ProfileIdentityQuery{}) || !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
		t.Fatalf("neighboring application read = %+v, %v", got, err)
	}
	witnessAvailable = false
	if got, err := read(identityApplication); got != (ProfileIdentityQuery{}) || !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
		t.Fatalf("missing creation witness read = %+v, %v", got, err)
	}
	witnessAvailable = true
	f.mu.Lock()
	f.replaceNamespaceAfterServiceRead = true
	f.mu.Unlock()
	if got, err := read(identityApplication); got != (ProfileIdentityQuery{}) || !errors.Is(err, ErrWorkloadIdentityMismatch) {
		t.Fatalf("replaced Namespace read = %+v, %v", got, err)
	}
	if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
		t.Fatalf("readback issued writes: Namespace=%d ServiceAccount=%d", ns, sa)
	}
}

func TestWorkloadIdentityProvisionPreparesCurrentReceiptForBothNativeWrites(t *testing.T) {
	f, query := preparedIdentityFixture(t)
	p := f.provisioner(t, WorkloadIdentityCreateAudit{})
	key := WorkloadIdentityKey{ClusterID: identityCluster, AccountID: identityAccount}
	revoked := errors.New("the assignment changed after preparing the receipt")
	calls := 0
	authorize := func(ctx context.Context) error {
		calls++
		if calls < 3 {
			return nil
		}
		current, err := f.journal.LoadWorkloadIdentity(ctx, key)
		if err != nil || current == nil || current.Prepared.Scope != query.CreateScope || current.Prepared.Key.Kind != "Namespace" {
			t.Fatalf("the last authorization check did not see the exact prepared receipt: %+v, %v", current, err)
		}
		return revoked
	}
	if got, err := p.Ensure(t.Context(), query, authorize); got != (ProfileIdentityQuery{}) || !errors.Is(err, revoked) {
		t.Fatalf("Ensure before revocation = %+v, %v", got, err)
	}
	if current, err := f.journal.LoadWorkloadIdentity(t.Context(), key); current != nil || err != nil {
		t.Fatalf("the unsent receipt was retained: %+v, %v", current, err)
	}
	if ns, sa := f.postCounts(); ns != 0 || sa != 0 {
		t.Fatalf("revoked authority dispatched writes: Namespace %d, ServiceAccount %d", ns, sa)
	}
	if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != identityReceipt(identityApplication) || err != nil {
		t.Fatalf("Ensure with live authority = %+v, %v", got, err)
	}
	for _, application := range []string{"", identityApplication} {
		key.ApplicationID = application
		record, err := f.journal.LoadWorkloadIdentity(t.Context(), key)
		if err != nil || record == nil || record.UID == "" || record.Prepared.Scope != query.CreateScope ||
			record.Prepared.Actor.Username != identityWriter || record.Prepared.Actor.UID != identityWriterUID ||
			record.Prepared.Actor.CredentialID != "JTI=10c27bb4-63a2-44ed-b319-da10efa91e22" {
			t.Fatalf("completed receipt did not bind the exact native actor and Iori target: %+v, %v", record, err)
		}
	}
}

func TestWorkloadIdentityProvisionRecoversOnlyWithMatchingAdmissionWitness(t *testing.T) {
	for _, test := range []struct{ collection, kind string }{
		{identityNamespaces, "Namespace"}, {identityAccounts, "ServiceAccount"},
	} {
		t.Run(test.kind, func(t *testing.T) {
			f, query := preparedIdentityFixture(t)
			f.mu.Lock()
			f.loseReply = test.collection
			f.mu.Unlock()
			p := f.provisioner(t, WorkloadIdentityCreateAudit{})
			want := identityReceipt(identityApplication)
			var witness UID
			read := func(_ context.Context, prepared PreparedWorkloadCreate) (UID, error) {
				if !prepared.Valid() || prepared.Scope != query.CreateScope {
					t.Fatalf("unexpected preparation %+v", prepared.Scope)
				}
				if prepared.Key.Kind == test.kind {
					return witness, nil
				}
				if prepared.Key.Kind == "Namespace" {
					return want.NamespaceUID, nil
				}
				return want.ServiceAccountUID, nil
			}
			p.readWitness = read
			if _, err := p.Ensure(t.Context(), query, allowIdentityProvision); !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
				t.Fatalf("lost native reply = %v", err)
			}
			restarted := f.provisioner(t, WorkloadIdentityCreateAudit{})
			restarted.readWitness = read
			if _, err := restarted.Ensure(t.Context(), query, allowIdentityProvision); !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
				t.Fatalf("missing admission witness = %v", err)
			}
			witness = "other-lifetime"
			if _, err := restarted.Ensure(t.Context(), query, allowIdentityProvision); !errors.Is(err, ErrWorkloadIdentityMismatch) {
				t.Fatalf("admitted UID without matching live lifetime = %v", err)
			}
			witness = want.NamespaceUID
			if test.kind == "ServiceAccount" {
				witness = want.ServiceAccountUID
			}
			if got, err := restarted.Ensure(t.Context(), query, allowIdentityProvision); err != nil || got != want {
				t.Fatalf("exact witness and readback = %+v, %v", got, err)
			}
			if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
				t.Fatalf("recovery issued %d Namespace and %d ServiceAccount POSTs", ns, sa)
			}
		})
	}
}

func TestIdentityReplacesOnlyAnExpiredFencedAbsentAttempt(t *testing.T) {
	for _, tc := range []struct {
		kind, collection, application, path string
		ns, sa                              int
	}{
		{"Namespace", identityNamespaces, "", identityNamespace, 2, 1},
		{"ServiceAccount", identityAccounts, identityApplication, identityServiceA, 1, 2},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f, query := preparedIdentityFixture(t)
			f.mu.Lock()
			f.timeout = tc.collection
			f.mu.Unlock()
			key := WorkloadIdentityKey{ClusterID: identityCluster, AccountID: identityAccount, ApplicationID: tc.application}
			want := identityReceipt(identityApplication)
			p := f.provisioner(t, WorkloadIdentityCreateAudit{})
			var pending WorkloadIdentityRecord
			p.readWitness = func(_ context.Context, prepared PreparedWorkloadCreate) (UID, error) {
				if prepared.AuditID == pending.AuditID {
					return "", ErrWorkloadIdentityUnconfirmed
				}
				if prepared.Key.Kind == "Namespace" {
					return want.NamespaceUID, nil
				}
				return want.ServiceAccountUID, nil
			}
			check := func(q WorkloadIdentityQuery, expected error) {
				t.Helper()
				got, err := p.Ensure(t.Context(), q, allowIdentityProvision)
				if !errors.Is(err, expected) || expected == nil && got != want {
					t.Fatalf("Ensure = %+v, %v, expected %v", got, err, expected)
				}
			}
			load := func() WorkloadIdentityRecord {
				t.Helper()
				got, err := f.journal.LoadWorkloadIdentity(t.Context(), key)
				if err != nil || got == nil {
					t.Fatalf("missing reservation: %v", err)
				}
				return *got
			}
			check(query, ErrWorkloadIdentityUnconfirmed)
			pending = load()
			if pending.UID != "" || !pending.Prepared.ReadyAt(time.Now()) {
				t.Fatal("expected a live, unconfirmed dispatch after 504")
			}
			f.mu.Lock()
			f.timeout = ""
			f.mu.Unlock()
			var closes int
			closeErr := errors.New("ambiguous closure")
			closeAttempt := func(_ context.Context, prepared PreparedWorkloadCreate) error {
				closes++
				if prepared != pending.Prepared || prepared.ExpiresUnix > time.Now().Unix() {
					t.Fatal("wrong request or premature closure")
				}
				return closeErr
			}
			p.closeExpired = closeAttempt
			check(query, ErrWorkloadIdentityUnconfirmed)
			pending.Prepared.ExpiresUnix = time.Now().Unix() - 1
			f.journal.mu.Lock()
			f.journal.records[key] = pending
			f.journal.mu.Unlock()
			other := query
			other.CreateScope.ControllerID = "other-controller"
			check(other, ErrWorkloadIdentityUnconfirmed)
			legacy := pending
			legacy.AdmissionRequired = false
			f.journal.mu.Lock()
			f.journal.records[key] = legacy
			f.journal.mu.Unlock()
			check(query, ErrWorkloadIdentityUnconfirmed)
			if load() != legacy {
				t.Fatal("legacy dispatch was not fenced at its original admission")
			}
			f.journal.mu.Lock()
			f.journal.records[key] = pending
			f.journal.mu.Unlock()
			p.closeExpired = nil
			check(query, ErrWorkloadIdentityUnconfirmed)
			if closes != 0 || pending != load() {
				t.Fatal("previous intent changed before proof of exclusion")
			}
			p.closeExpired = closeAttempt
			check(query, ErrWorkloadIdentityUnconfirmed)
			if closes != 1 || pending != load() {
				t.Fatal("ambiguous closure allowed replacement")
			}
			closeErr = nil
			f.mu.Lock()
			f.objects[tc.path] = []byte("{}")
			f.mu.Unlock()
			check(query, ErrWorkloadIdentityOccupied)
			if closes != 2 || pending != load() {
				t.Fatal("occupied name allowed replacement")
			}
			f.mu.Lock()
			delete(f.objects, tc.path)
			f.mu.Unlock()
			// A superseding declaration can recover the exact same native identity.
			query.CreateScope.Revision++
			query.CreateScope.SpecDigest = "sha256:" + strings.Repeat("b", 64)
			check(query, nil)
			check(query, nil)
			completed := load()
			if closes != 3 || completed.UID == "" || completed.Marker == pending.Marker ||
				completed.AuditID == pending.AuditID || completed.Prepared.Scope != query.CreateScope ||
				completed.Prepared.NamespaceUID != pending.Prepared.NamespaceUID || !completed.Prepared.Valid() {
				t.Fatal("new dispatch did not rotate its identity and retain the authoritative target")
			}
			if ns, sa := f.postCounts(); ns != tc.ns || sa != tc.sa {
				t.Fatalf("POST counts = %d, %d", ns, sa)
			}
		})
	}
}

func TestNativeIdentityReservationSurvivesLostCASReply(t *testing.T) {
	f, query := preparedIdentityFixture(t)
	p := f.provisioner(t, WorkloadIdentityCreateAudit{})
	p.readWitness = func(context.Context, PreparedWorkloadCreate) (UID, error) {
		return "", ErrWorkloadIdentityUnconfirmed
	}
	f.journal.loseReservationAck = true
	if _, err := p.Ensure(t.Context(), identityQuery(identityApplication), allowIdentityProvision); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing admission scope: %v", err)
	}
	if _, err := p.Ensure(t.Context(), query, allowIdentityProvision); !errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
		t.Fatalf("lost reservation response: %v", err)
	}
	key := WorkloadIdentityKey{ClusterID: identityCluster, AccountID: identityAccount}
	record, err := f.journal.LoadWorkloadIdentity(t.Context(), key)
	if err != nil || record == nil || !record.AdmissionRequired || !record.Prepared.Valid() || record.UID != "" {
		t.Fatalf("incomplete reservation after lost response: %v", err)
	}
	if ns, sa := f.postCounts(); ns != 0 || sa != 0 {
		t.Fatalf("sent a request without durable confirmation: %d/%d", ns, sa)
	}
	r := workloadIdentityResource{key: key, kind: "Namespace", name: identityAccount}
	record.Prepared.ExpiresUnix = time.Now().Unix() - 1
	sibling := query.CreateScope
	sibling.Address.ApplicationID = identityApplicationB
	sibling.Address.EnvironmentID = "ien-00000000000000002"
	if !r.matchesExpired(*record, sibling) {
		t.Fatal("a sibling could not retire the excluded shared Namespace attempt")
	}
	sibling.Address.AccountID = "another-account"
	if r.matchesExpired(*record, sibling) {
		t.Fatal("another account could retire the pending Namespace")
	}
}

func TestIdentityClosureNeedsAnAdmissionReader(t *testing.T) {
	f, _ := preparedIdentityFixture(t)
	_, err := NewWorkloadIdentityProvisioner(WorkloadIdentityProvisionerConfig{
		ProfileIdentityConfig: f.config, Journal: f.journal,
		CloseExpired: func(context.Context, PreparedWorkloadCreate) error { return nil },
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("closure without admission evidence: %v", err)
	}
}

func preparedIdentityFixture(t *testing.T) (*identityProvisionFixture, WorkloadIdentityQuery) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"sub": identityWriter, "jti": "10c27bb4-63a2-44ed-b319-da10efa91e22",
		"kubernetes.io": map[string]any{
			"namespace":      "iori",
			"serviceaccount": map[string]string{"name": "identity-provisioner", "uid": identityWriterUID},
			"pod":            map[string]string{"name": "controller-pod", "uid": "22a4d3b7-8bad-4a8d-9c63-4b40c46ba7ca"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newIdentityProvisionFixtureWithBearer(t, "eyJhbGciOiJFZERTQSJ9."+base64.RawURLEncoding.EncodeToString(raw)+".fixture")
	query := identityQuery(identityApplication)
	digest := "sha256:" + strings.Repeat("a", 64)
	query.CreateScope = PreparedWorkloadCreateScope{
		InstallationID: "installation-a", ControllerID: "controller-a", TargetID: "workload-slot", ComponentID: "worker",
		Address: fenceproof.Address{AccountID: identityAccount, ApplicationID: identityApplication,
			ProjectID: "project-a", EnvironmentID: "ien-00000000000000001"},
		Generation: 1, Revision: 2, TargetsDigest: digest, SpecDigest: digest, PolicyDigest: digest,
	}
	return f, query
}

func TestWorkloadIdentityProvisionConcurrentReservationSendsOneCreate(t *testing.T) {
	f := newIdentityProvisionFixture(t)
	f.mu.Lock()
	f.pauseCreate = make(chan struct{})
	f.resumeCreate = make(chan struct{})
	f.mu.Unlock()
	resume := sync.OnceFunc(func() { close(f.resumeCreate) })
	defer resume()
	leader := f.provisioner(t, WorkloadIdentityCreateAudit{})
	query := identityQuery(identityApplication)
	follower := f.provisioner(t, WorkloadIdentityCreateAudit{})
	done := make(chan error, 1)
	go func() {
		got, err := leader.Ensure(t.Context(), query, allowIdentityProvision)
		if err == nil && got != identityReceipt(identityApplication) {
			err = errors.New("leader returned an unexpected receipt")
		}
		done <- err
	}()
	select {
	case <-f.pauseCreate:
	case err := <-done:
		t.Fatalf("leader returned early: %v", err)
	}
	if got, err := follower.Ensure(t.Context(), query, allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
		!errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
		t.Fatalf("follower read in-flight reservation = %+v, %v", got, err)
	}
	resume()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, err := follower.Ensure(t.Context(), query, allowIdentityProvision); got != identityReceipt(identityApplication) || err != nil {
		t.Fatalf("follower retry = %+v, %v", got, err)
	}
	if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
		t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
	}
}

func TestWorkloadIdentityProvisionRevocationAndUncertainJournal(t *testing.T) {
	t.Run("revoked before ServiceAccount dispatch", func(t *testing.T) {
		f := newIdentityProvisionFixture(t)
		p := f.provisioner(t, WorkloadIdentityCreateAudit{})
		revoked := errors.New("exact Iori target revoked")
		calls := 0
		authorize := func(context.Context) error {
			calls++
			if calls >= 3 {
				return revoked
			}
			return nil
		}
		query := identityQuery(identityApplication)
		if got, err := p.Ensure(t.Context(), query, authorize); got != (ProfileIdentityQuery{}) || !errors.Is(err, revoked) {
			t.Fatalf("Ensure = %+v, %v after dropping authority", got, err)
		}
		if ns, sa := f.postCounts(); ns != 1 || sa != 0 {
			t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
		}
		if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != identityReceipt(identityApplication) || err != nil {
			t.Fatalf("Ensure with renewed authority = %+v, %v", got, err)
		}
		if got, err := p.Ensure(t.Context(), query, func(context.Context) error { return revoked }); got != (ProfileIdentityQuery{}) ||
			!errors.Is(err, revoked) {
			t.Fatalf("committed receipt after revocation = %+v, %v", got, err)
		}
	})
	t.Run("uncertain reservation durability", func(t *testing.T) {
		f := newIdentityProvisionFixture(t)
		f.journal.loseReservationAck = true
		p := f.provisioner(t, WorkloadIdentityCreateAudit{})
		for range 2 {
			if got, err := p.Ensure(t.Context(), identityQuery(identityApplication), allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
				!errors.Is(err, ErrWorkloadIdentityUnconfirmed) {
				t.Fatalf("Ensure = %+v, %v with an uncertain recorded reservation", got, err)
			}
		}
		if ns, sa := f.postCounts(); ns != 0 || sa != 0 {
			t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
		}
	})
}

func TestWorkloadIdentityProvisionLostReplyRequiresExactNativeAudit(t *testing.T) {
	for _, lost := range []string{identityNamespaces, identityAccounts} {
		t.Run(lost, func(t *testing.T) {
			f := newIdentityProvisionFixture(t)
			f.mu.Lock()
			f.loseReply = lost
			f.mu.Unlock()
			query := identityQuery(identityApplication)
			for _, check := range []struct {
				name string
				edit func(map[string]any)
			}{
				{name: "absent audit"},
				{name: "other writer UID", edit: func(event map[string]any) {
					event["user"] = map[string]string{"username": identityWriter, "uid": "another-writer"}
				}},
				{name: "impersonated writer", edit: func(event map[string]any) {
					event["impersonatedUser"] = map[string]string{"username": identityWriter, "uid": identityWriterUID}
				}},
				{name: "other dispatch", edit: func(event map[string]any) {
					event["auditID"] = "674bea1a-8687-4fc3-90ad-3e4786b9dfed"
				}},
				{name: "different resource", edit: func(event map[string]any) {
					event["requestURI"] = identityAccounts + "?dryRun=All"
				}},
				{name: "unsuccessful result", edit: func(event map[string]any) {
					event["responseStatus"] = map[string]int{"code": http.StatusConflict}
				}},
				{name: "different request marker", edit: func(event map[string]any) {
					request := event["requestObject"].(map[string]any)
					metadata := request["metadata"].(map[string]any)
					metadata["annotations"].(map[string]any)[WorkloadIdentityIntentAnnotation] = "sha256:" + strings.Repeat("a", 64)
				}},
				{name: "wrong candidate UID", edit: func(event map[string]any) {
					response := event["responseObject"].(map[string]any)
					response["metadata"].(map[string]any)["uid"] = "unrelated-uid"
				}},
			} {
				t.Run(check.name, func(t *testing.T) {
					audit := WorkloadIdentityCreateAudit{}
					if check.edit != nil {
						audit = f.audit(t, check.edit)
					}
					p := f.provisioner(t, audit)
					if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
						(!errors.Is(err, ErrWorkloadIdentityUnconfirmed) && !errors.Is(err, ErrWorkloadIdentityMismatch)) {
						t.Fatalf("Ensure with invalid audit = %+v, %v", got, err)
					}
				})
			}
			p := f.provisioner(t, f.audit(t, nil))
			if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != identityReceipt(identityApplication) || err != nil {
				t.Fatalf("Ensure with exact audit = %+v, %v", got, err)
			}
			if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
				t.Fatalf("lost reply caused repeated writes: Namespace %d, ServiceAccount %d", ns, sa)
			}
		})
	}
}

func TestWorkloadIdentityProvisionRefusesCollisionAndReplacement(t *testing.T) {
	t.Run("pre-existing Namespace", func(t *testing.T) {
		f := newIdentityProvisionFixture(t)
		f.mu.Lock()
		f.objects[identityNamespace] = []byte(profileNamespace)
		f.mu.Unlock()
		p := f.provisioner(t, WorkloadIdentityCreateAudit{})
		if got, err := p.Ensure(t.Context(), identityQuery(identityApplication), allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
			!errors.Is(err, ErrWorkloadIdentityOccupied) {
			t.Fatalf("Ensure adopted an existing Namespace: %+v, %v", got, err)
		}
		if ns, sa := f.postCounts(); ns != 0 || sa != 0 {
			t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
		}
	})
	t.Run("native CREATE conflict", func(t *testing.T) {
		f := newIdentityProvisionFixture(t)
		f.mu.Lock()
		f.conflict = identityAccounts
		f.mu.Unlock()
		p := f.provisioner(t, f.audit(t, nil))
		for _, want := range []error{ErrWorkloadIdentityOccupied, ErrWorkloadIdentityUnconfirmed} {
			if got, err := p.Ensure(t.Context(), identityQuery(identityApplication), allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
				!errors.Is(err, want) {
				t.Fatalf("Ensure returned %+v, %v for conflict, want %v", got, err, want)
			}
		}
		if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
			t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
		}
	})
	for _, check := range []struct {
		name, path string
		edit       func(string) string
	}{
		{name: "different Namespace UID", path: identityNamespace, edit: func(raw string) string {
			return strings.ReplaceAll(raw, `"namespace-a"`, `"namespace-replacement"`)
		}},
		{name: "different ServiceAccount UID", path: identityServiceA, edit: func(raw string) string {
			return strings.ReplaceAll(raw, `"sa-1"`, `"sa-replacement"`)
		}},
		{name: "ServiceAccount deleted", path: identityServiceA, edit: func(string) string { return "" }},
		{name: "missing protected marker", path: identityServiceA, edit: func(raw string) string {
			return strings.ReplaceAll(raw, WorkloadIdentityIntentAnnotation, "example.test/foreign")
		}},
		{name: "different parent UID annotation", path: identityServiceA, edit: func(raw string) string {
			return strings.ReplaceAll(raw, `"namespace-a"`, `"namespace-replacement"`)
		}},
		{name: "unsafe ServiceAccount", path: identityServiceA, edit: func(raw string) string {
			return strings.ReplaceAll(raw, `"automountServiceAccountToken":false`, `"automountServiceAccountToken":true`)
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			f := newIdentityProvisionFixture(t)
			p := f.provisioner(t, WorkloadIdentityCreateAudit{})
			query := identityQuery(identityApplication)
			if _, err := p.Ensure(t.Context(), query, allowIdentityProvision); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			f.objects[check.path] = []byte(check.edit(string(f.objects[check.path])))
			f.mu.Unlock()
			if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
				!errors.Is(err, ErrWorkloadIdentityMismatch) {
				t.Fatalf("Ensure accepted a replacement: %+v, %v", got, err)
			}
			if ns, sa := f.postCounts(); ns != 1 || sa != 1 {
				t.Fatalf("Namespace and ServiceAccount POST counts = %d, %d", ns, sa)
			}
		})
	}
}

func TestWorkloadIdentityProvisionRejectsNamespaceChangeDuringServiceAccountRead(t *testing.T) {
	f := newIdentityProvisionFixture(t)
	p := f.provisioner(t, WorkloadIdentityCreateAudit{})
	query := identityQuery(identityApplication)
	if _, err := p.Ensure(t.Context(), query, allowIdentityProvision); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.replaceNamespaceAfterServiceRead = true
	f.mu.Unlock()
	if got, err := p.Ensure(t.Context(), query, allowIdentityProvision); got != (ProfileIdentityQuery{}) ||
		!errors.Is(err, ErrWorkloadIdentityMismatch) {
		t.Fatalf("Ensure accepted an unstable pair: %+v, %v", got, err)
	}
}

func identityQuery(application string) WorkloadIdentityQuery {
	return WorkloadIdentityQuery{AccountID: identityAccount, ApplicationID: application}
}

func identityServiceUID(application string) UID {
	return UID("sa-" + application[len(application)-1:])
}

func identityReceipt(application string) ProfileIdentityQuery {
	return ProfileIdentityQuery{
		ClusterID: identityCluster, AccountID: identityAccount, ApplicationID: application,
		NamespaceUID: "namespace-a", ServiceAccountUID: identityServiceUID(application),
	}
}

func allowIdentityProvision(context.Context) error { return nil }

type identityProvisionJournal struct {
	mu                 sync.Mutex
	records            map[WorkloadIdentityKey]WorkloadIdentityRecord
	loseReservationAck bool
}

func (j *identityProvisionJournal) LoadWorkloadIdentity(_ context.Context, key WorkloadIdentityKey) (*WorkloadIdentityRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	record, ok := j.records[key]
	if !ok {
		return nil, nil
	}
	return &record, nil
}

func (j *identityProvisionJournal) CompareAndSwapWorkloadIdentity(_ context.Context, key WorkloadIdentityKey,
	previous, next *WorkloadIdentityRecord,
) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	current, ok := j.records[key]
	if ok != (previous != nil) || (ok && current != *previous) {
		return false, nil
	}
	if next == nil {
		delete(j.records, key)
	} else {
		j.records[key] = *next
	}
	if previous == nil && j.loseReservationAck {
		return false, errors.New("uncertain durable acknowledgement")
	}
	return true, nil
}

type identityProvisionFixture struct {
	config  ProfileIdentityConfig
	journal *identityProvisionJournal
	bearer  string

	mu                               sync.Mutex
	objects                          map[string][]byte
	audits                           map[string][]byte
	namespacePosts, applicationPosts int
	loseReply, conflict, timeout     string
	pauseCreate, resumeCreate        chan struct{}
	replaceNamespaceAfterServiceRead bool
}

func newIdentityProvisionFixture(t *testing.T) *identityProvisionFixture {
	t.Helper()
	return newIdentityProvisionFixtureWithBearer(t, "test-reader")
}

func newIdentityProvisionFixtureWithBearer(t *testing.T, bearer string) *identityProvisionFixture {
	t.Helper()
	f := &identityProvisionFixture{
		journal: &identityProvisionJournal{records: make(map[WorkloadIdentityKey]WorkloadIdentityRecord)}, bearer: bearer,
		objects: make(map[string][]byte), audits: make(map[string][]byte),
	}
	_, native := testReader(t, func(w http.ResponseWriter, r *http.Request) { f.serve(t, w, r) }, func(cfg *Config) {
		cfg.Credentials = func(context.Context) (string, error) { return bearer, nil }
	})
	f.config = ProfileIdentityConfig{
		ClusterID: identityCluster, Origin: native.Origin, RootCAs: native.RootCAs, Timeout: native.Timeout, Credentials: native.Credentials,
	}
	return f
}

func (f *identityProvisionFixture) provisioner(t *testing.T, audit WorkloadIdentityCreateAudit) *WorkloadIdentityProvisioner {
	t.Helper()
	p, err := NewWorkloadIdentityProvisioner(WorkloadIdentityProvisionerConfig{ProfileIdentityConfig: f.config, Journal: f.journal, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *identityProvisionFixture) postCounts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.namespacePosts, f.applicationPosts
}

func (f *identityProvisionFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+f.bearer ||
		r.Header.Get("Cache-Control") != "no-cache, no-store" || r.Header.Get("Accept") != "application/json" {
		t.Errorf("unexpected native request %s %s", r.Method, r.URL)
		http.Error(w, "wrong request", http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodGet && (r.URL.Path == identityNamespace || r.URL.Path == identityServiceA || r.URL.Path == identityServiceB):
		f.serveRead(w, r.URL.Path)
	case r.Method == http.MethodPost && (r.URL.Path == identityNamespaces || r.URL.Path == identityAccounts):
		f.serveCreate(t, w, r)
	default:
		t.Errorf("unexpected native method or path %s %s", r.Method, r.URL)
		http.Error(w, "wrong method or path", http.StatusForbidden)
	}
}

func (f *identityProvisionFixture) serveRead(w http.ResponseWriter, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := f.objects[path]
	if path == identityServiceA && f.replaceNamespaceAfterServiceRead {
		f.objects[identityNamespace] = bytes.ReplaceAll(f.objects[identityNamespace], []byte(`"namespace-a"`), []byte(`"namespace-replacement"`))
	}
	if len(body) != 0 {
		writeSlotStatus(w, http.StatusOK, body)
		return
	}
	resource := "serviceaccounts"
	if path == identityNamespace {
		resource = "namespaces"
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	raw, _ := json.Marshal(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": http.StatusNotFound,
		"details": map[string]string{"kind": resource, "name": name},
	})
	writeSlotStatus(w, http.StatusNotFound, raw)
}

func (f *identityProvisionFixture) serveCreate(t *testing.T, w http.ResponseWriter, r *http.Request) {
	request, err := io.ReadAll(r.Body)
	var payload struct {
		Kind      string `json:"kind"`
		Version   string `json:"apiVersion"`
		Automount *bool  `json:"automountServiceAccountToken"`
		Metadata  struct {
			Namespace   string            `json:"namespace"`
			Name        string            `json:"name"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err != nil || json.Unmarshal(request, &payload) != nil || payload.Version != "v1" || !jwsv1.ValidJTI(r.Header.Get("Audit-ID")) {
		t.Error("invalid native CREATE body or Audit-ID")
		http.Error(w, "bad create", http.StatusBadRequest)
		return
	}
	key := WorkloadIdentityKey{ClusterID: identityCluster, AccountID: identityAccount}
	resource, uid := "namespaces", UID("namespace-a")
	if r.URL.Path == identityNamespaces {
		if payload.Kind != "Namespace" || payload.Metadata.Name != identityAccount || payload.Metadata.Namespace != "" ||
			payload.Automount != nil || len(payload.Metadata.Annotations) != 1 {
			t.Error("incorrect Namespace CREATE")
			http.Error(w, "incorrect Namespace", http.StatusBadRequest)
			return
		}
	} else {
		if payload.Kind != "ServiceAccount" || !jwsv1.ValidApplicationID(payload.Metadata.Name) || payload.Metadata.Namespace != identityAccount ||
			payload.Automount == nil || *payload.Automount || len(payload.Metadata.Annotations) != 2 ||
			payload.Metadata.Annotations[WorkloadIdentityNamespaceUIDAnnotation] != "namespace-a" {
			t.Error("incorrect ServiceAccount CREATE")
			http.Error(w, "incorrect ServiceAccount", http.StatusBadRequest)
			return
		}
		key.ApplicationID = payload.Metadata.Name
		resource, uid = "serviceaccounts", identityServiceUID(payload.Metadata.Name)
	}
	marker := payload.Metadata.Annotations[WorkloadIdentityIntentAnnotation]
	attempt, err := f.journal.LoadWorkloadIdentity(r.Context(), key)
	if err != nil || attempt == nil || attempt.UID != "" || attempt.Marker != marker || attempt.AuditID != r.Header.Get("Audit-ID") ||
		!validWorkloadMarker(marker, "sha256:") || r.Header.Get("Idempotency-Key") != "" {
		t.Error("CREATE lacked an exact durable reservation")
	}
	if attempt != nil && attempt.Prepared != (PreparedWorkloadCreate{}) {
		digest, err := nativecreate.Digest(request)
		if r.UserAgent() != nativecreate.FieldManager || err != nil || digest != attempt.Prepared.ObjectDigest ||
			!attempt.Prepared.Valid() || attempt.Prepared.Key.Kind != payload.Kind ||
			attempt.Prepared.NamespaceUID != UID(payload.Metadata.Annotations[WorkloadIdentityNamespaceUIDAnnotation]) {
			t.Error("CREATE did not match its armed native receipt")
		}
	}
	response := bytes.Replace(request, []byte(`"metadata":{`), []byte(`"metadata":{"uid":"`+string(uid)+`","resourceVersion":"41",`), 1)
	if resource == "namespaces" {
		response = append(response[:len(response)-1], []byte(`,"status":{"phase":"Active"}}`)...)
	}
	f.mu.Lock()
	if resource == "namespaces" {
		f.namespacePosts++
	} else {
		f.applicationPosts++
	}
	if r.URL.Path == f.timeout {
		f.mu.Unlock()
		http.Error(w, "admission timed out", http.StatusGatewayTimeout)
		return
	}
	if r.URL.Path == f.conflict {
		f.mu.Unlock()
		writeSlotStatus(w, http.StatusConflict, []byte(`{"apiVersion":"v1","kind":"Status","code":409,"reason":"AlreadyExists"}`))
		return
	}
	f.objects[r.URL.Path+"/"+payload.Metadata.Name] = response
	f.audits[r.Header.Get("Audit-ID")], _ = json.Marshal(map[string]any{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse", "auditID": r.Header.Get("Audit-ID"),
		"stage": "ResponseComplete", "verb": "create", "requestURI": r.URL.Path,
		"requestReceivedTimestamp": "2026-12-15T10:00:00Z", "stageTimestamp": "2026-12-15T10:00:01Z",
		"user": map[string]string{"username": identityWriter, "uid": identityWriterUID},
		"objectRef": map[string]string{
			"resource": resource, "apiVersion": "v1", "namespace": payload.Metadata.Namespace, "name": payload.Metadata.Name,
		},
		"responseStatus": map[string]int{"code": http.StatusCreated},
		"requestObject":  json.RawMessage(request), "responseObject": json.RawMessage(response),
	})
	pause, resume, loseReply := f.pauseCreate, f.resumeCreate, r.URL.Path == f.loseReply
	f.mu.Unlock()

	if resource == "namespaces" && pause != nil {
		close(pause)
		select {
		case <-resume:
		case <-r.Context().Done():
			return
		}
	}
	if loseReply {
		panic(http.ErrAbortHandler)
	}
	writeSlotStatus(w, http.StatusCreated, response)
}

func (f *identityProvisionFixture) audit(t *testing.T, edit func(map[string]any)) WorkloadIdentityCreateAudit {
	t.Helper()
	return WorkloadIdentityCreateAudit{
		Writer: identityWriter, WriterUID: identityWriterUID,
		Read: func(_ context.Context, id, writer, uid string) ([]byte, error) {
			if writer != identityWriter || uid != identityWriterUID {
				t.Errorf("audit read with unexpected authority %q %q", writer, uid)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			raw := f.audits[id]
			if edit == nil || len(raw) == 0 {
				return bytes.Clone(raw), nil
			}
			var event map[string]any
			if err := json.Unmarshal(raw, &event); err != nil {
				return nil, err
			}
			edit(event)
			return json.Marshal(event)
		},
	}
}
