// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const cnpgCreateTestToken = "fixture-writer-token"

func TestCNPGCreateClientPostsOnlyExactPlanObjects(t *testing.T) {
	for _, tc := range []struct {
		kind, resource, name string
		operation            dborderowner.EffectOperation
	}{
		{"Cluster", "clusters", "notes", dborderowner.CreateCluster},
		{"DatabaseRole", "databaseroles", "notes-migration", dborderowner.CreateMigrationRole},
		{"DatabaseRole", "databaseroles", "notes-runtime", dborderowner.CreateRuntimeRole},
		{"Database", "databases", "notes-application", dborderowner.CreateDatabase},
	} {
		t.Run(string(tc.operation), func(t *testing.T) {
			target := fixtureTarget()
			target.Kind, target.Resource, target.Name = tc.kind, tc.resource, tc.name
			body := fixtureBody(target, `{"example":"approved"}`)
			created := cnpgCreateTestObject(t, body)
			var calls atomic.Int32
			var reserved atomic.Pointer[string]
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				got, err := io.ReadAll(r.Body)
				attempt := reserved.Load()
				if attempt == nil {
					t.Error("CREATE reached Kubernetes before a reservation")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				endpoint := "/apis/postgresql.cnpg.io/v1/namespaces/db-infra/" + tc.resource +
					"?fieldManager=iori-db-create-v1-" + *attempt + "&fieldValidation=Strict"
				if err != nil || !jwsv1.ValidJTI(*attempt) || !bytes.Equal(got, body) || r.Method != http.MethodPost || r.ProtoMajor != 1 ||
					r.RequestURI != endpoint || r.Header.Get("Authorization") != "Bearer "+cnpgCreateTestToken ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "" ||
					r.Header.Get("Impersonate-User") != "" {
					t.Error("CREATE request differs from the enrolled plan or native writer route")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(created)
			}))
			defer server.Close()
			cfg, order := cnpgCreateClientTestConfig(t, server, target, tc.operation, body)
			reserve := cfg.Reserve
			cfg.Reserve = func(ctx context.Context, intent dborderowner.EffectIntent, attemptID string) error {
				if err := reserve(ctx, intent, attemptID); err != nil {
					return err
				}
				reserved.Store(&attemptID)
				return nil
			}
			client, err := NewCNPGCreateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Create(t.Context(), order, target, tc.operation, body); err != nil || calls.Load() != 1 {
				t.Fatalf("exact plan CREATE returned %v after %d requests", err, calls.Load())
			}
		})
	}
}

func TestCNPGCreateClientPreflightRejectsBeforePost(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	for _, tc := range []struct {
		name    string
		amend   func(*CNPGCreateClientConfig, *dborderowner.EffectOrder, *CreateTarget, *[]byte)
		wantErr error
	}{
		{"replacement namespace", func(_ *CNPGCreateClientConfig, _ *dborderowner.EffectOrder, target *CreateTarget, _ *[]byte) {
			target.NamespaceUID = uid(99)
		}, dborderowner.ErrInvalid},
		{"different order", func(_ *CNPGCreateClientConfig, order *dborderowner.EffectOrder, _ *CreateTarget, _ *[]byte) {
			order.DecisionID = uid(99)
		}, dborderowner.ErrDenied},
		{"different body", func(_ *CNPGCreateClientConfig, _ *dborderowner.EffectOrder, _ *CreateTarget, raw *[]byte) {
			*raw = fixtureBody(target, `{"example":"unapproved"}`)
		}, dborderowner.ErrDenied},
		{"injected UID", func(_ *CNPGCreateClientConfig, _ *dborderowner.EffectOrder, _ *CreateTarget, raw *[]byte) {
			*raw = cnpgCreateTestObject(t, body)
		}, dborderowner.ErrInvalid},
		{"inactive namespace", func(cfg *CNPGCreateClientConfig, _ *dborderowner.EffectOrder, _ *CreateTarget, _ *[]byte) {
			cfg.VerifyNamespace = func(context.Context, NamespaceTarget) error { return errors.New("sensitive namespace detail") }
		}, dborderowner.ErrUnavailable},
		{"invalid credential", func(cfg *CNPGCreateClientConfig, _ *dborderowner.EffectOrder, _ *CreateTarget, _ *[]byte) {
			cfg.Credentials = func(context.Context, NamespaceTarget, WriterIdentity) (string, error) {
				return "unexpected token format", nil
			}
		}, dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
			cfg.Reserve = func(context.Context, dborderowner.EffectIntent, string) error {
				t.Error("invalid preflight reached the reservation authority")
				return dborderowner.ErrUnavailable
			}
			candidate, raw := target, body
			tc.amend(&cfg, &order, &candidate, &raw)
			client, err := NewCNPGCreateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Create(t.Context(), order, candidate, dborderowner.CreateCluster, raw); err != tc.wantErr || calls.Load() != 0 {
				t.Fatalf("preflight returned %v after %d requests", err, calls.Load())
			}
		})
	}
}

func TestCNPGCreateClientDoesNotSendWithoutConfirmedReservation(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
	reserve := cfg.Reserve
	cfg.Reserve = nil
	if client, err := NewCNPGCreateClient(cfg); client != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("writer accepted installation without a reservation authority")
	}
	retire := cfg.Retire
	cfg.Reserve, cfg.Retire = reserve, nil
	if client, err := NewCNPGCreateClient(cfg); client != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("writer accepted installation without a retirement authority")
	}
	cfg.Retire = retire
	cfg.Reserve = func(context.Context, dborderowner.EffectIntent, string) error {
		return errors.New("private uncertain reservation result")
	}
	client, err := NewCNPGCreateClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Create(t.Context(), order, target, dborderowner.CreateCluster, body); err != dborderowner.ErrUnavailable || calls.Load() != 0 {
		t.Fatalf("uncertain reservation returned %v after %d requests", err, calls.Load())
	}
}

func TestCNPGCreateClientRetiresUnsentReservationAfterCallerDeadline(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
	var intent dborderowner.EffectIntent
	var attemptID string
	reserve := cfg.Reserve
	cfg.Reserve = func(ctx context.Context, reserved dborderowner.EffectIntent, attempt string) error {
		if err := reserve(ctx, reserved, attempt); err != nil {
			return err
		}
		intent, attemptID = reserved, attempt
		<-ctx.Done()
		return nil
	}
	retired := false
	cfg.Retire = func(ctx context.Context, retiredIntent dborderowner.EffectIntent, retiredAttempt string) error {
		if retiredIntent != intent || retiredAttempt != attemptID || !jwsv1.ValidJTI(retiredAttempt) {
			t.Fatal("retirement did not close the confirmed reservation")
		}
		deadline, bounded := ctx.Deadline()
		if !bounded || ctx.Err() != nil || deadline.After(time.Now().Add(cnpgUnsentRetirementTimeout)) {
			t.Fatal("retirement lacks an independent bounded context")
		}
		retired = true
		return nil
	}
	client, err := NewCNPGCreateClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := client.Create(ctx, order, target, dborderowner.CreateCluster, body); err != dborderowner.ErrUnavailable || !retired || calls.Load() != 0 {
		t.Fatalf("deadline after reservation returned %v, retired=%v, requests=%d", err, retired, calls.Load())
	}
}

func TestCNPGCreateClientRequiresCurrentNativeGuardBeforeSending(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	cfg, _ := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
	cfg.ConfirmGuard = nil
	if client, err := NewCNPGCreateClient(cfg); client != nil || !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatal("native writer accepted an installation without a guard authority")
	}
	for _, tc := range []struct {
		name      string
		guardErr  error
		retireErr error
		want      error
	}{
		{"withdrawn guard", dborderowner.ErrDenied, nil, dborderowner.ErrUnavailable},
		{"expired guard", nil, nil, dborderowner.ErrUnavailable},
		{"unconfirmed retirement", dborderowner.ErrDenied, dborderowner.ErrUnavailable, ErrUnconfirmedCNPGCreate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
			reports, reservations, retirements := 0, 0, 0
			cfg.ConfirmGuard = func(_ context.Context, namespace NamespaceTarget, writer WriterIdentity) (time.Time, error) {
				if namespace != target.NamespaceTarget || writer != cfg.Writer {
					t.Fatal("queried the native guard for another namespace or writer")
				}
				reports++
				if reports == 1 {
					return time.Now().Add(time.Second), nil
				}
				return time.Now().Add(-time.Second), tc.guardErr
			}
			var intent dborderowner.EffectIntent
			var attemptID string
			reserve := cfg.Reserve
			cfg.Reserve = func(ctx context.Context, reserved dborderowner.EffectIntent, attempt string) error {
				if err := reserve(ctx, reserved, attempt); err != nil {
					return err
				}
				intent, attemptID = reserved, attempt
				reservations++
				return nil
			}
			cfg.Retire = func(_ context.Context, retiredIntent dborderowner.EffectIntent, retiredAttempt string) error {
				if retiredIntent != intent || retiredAttempt != attemptID || !jwsv1.ValidJTI(retiredAttempt) {
					t.Fatal("retirement did not close the confirmed reservation")
				}
				retirements++
				return tc.retireErr
			}
			client, err := NewCNPGCreateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = client.Create(t.Context(), order, target, dborderowner.CreateCluster, body)
			if err != tc.want || reports != 2 || reservations != 1 || retirements != 1 || requests.Load() != 0 {
				t.Fatalf("guard disappeared after reservation: err=%v guards=%d reservations=%d retirements=%d requests=%d",
					err, reports, reservations, retirements, requests.Load())
			}
			err = client.Create(t.Context(), order, target, dborderowner.CreateCluster, body)
			if err != dborderowner.ErrUnavailable || reports != 3 || reservations != 1 || retirements != 1 || requests.Load() != 0 {
				t.Fatalf("guard remained withdrawn: err=%v guards=%d reservations=%d retirements=%d requests=%d",
					err, reports, reservations, retirements, requests.Load())
			}
		})
	}
}

func TestCNPGCreateClientNeverFollowsOrRepeatsUnconfirmedPost(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"redirect", http.StatusSeeOther, nil},
		{"lost response", 0, nil},
		{"conflict", http.StatusConflict, []byte(`{"message":"private upstream detail"}`)},
		{"created wrong spec", http.StatusCreated, cnpgCreateTestObject(t, fixtureBody(target, `{"example":"changed"}`))},
		{"created malformed JSON", http.StatusCreated, []byte(`{"metadata":`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) != 1 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.status == 0 {
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error("could not simulate a lost native response")
						return
					}
					_ = conn.Close()
					return
				}
				w.Header().Set("Location", "/unexpected-fallback")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer server.Close()
			cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
			client, err := NewCNPGCreateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Create(t.Context(), order, target, dborderowner.CreateCluster, body); err != ErrUnconfirmedCNPGCreate || calls.Load() != 1 {
				t.Fatalf("uncertain CREATE returned %v after %d requests", err, calls.Load())
			}
			if err := client.Create(t.Context(), order, target, dborderowner.CreateCluster, body); err != dborderowner.ErrConflict || calls.Load() != 1 {
				t.Fatalf("retry of a pending reservation returned %v after %d requests", err, calls.Load())
			}
		})
	}
}

func TestCNPGCreateClientRejectsUntrustedAPIServer(t *testing.T) {
	target := fixtureTarget()
	body := fixtureBody(target, `{"example":"approved"}`)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	unrelated := fixturePeer(t, "spiffe://fixture.local/ns/control-plane/sa/unrelated")
	for _, tc := range []struct {
		name string
		edit func(*CNPGCreateClientConfig)
	}{
		{"untrusted CA", func(cfg *CNPGCreateClientConfig) {
			cfg.CAFile = cnpgCreateClientTestCA(t, unrelated.PeerCertificates[0])
		}},
		{"trusted CA with different key", func(cfg *CNPGCreateClientConfig) {
			cfg.ServerSPKISHA256 = sha256.Sum256(unrelated.PeerCertificates[0].RawSubjectPublicKeyInfo)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, order := cnpgCreateClientTestConfig(t, server, target, dborderowner.CreateCluster, body)
			tc.edit(&cfg)
			client, err := NewCNPGCreateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Create(t.Context(), order, target, dborderowner.CreateCluster, body); err != ErrUnconfirmedCNPGCreate || calls.Load() != 0 {
				t.Fatalf("untrusted HTTPS CREATE returned %v after %d requests", err, calls.Load())
			}
		})
	}
}

func cnpgCreateClientTestConfig(t *testing.T, server *httptest.Server, target CreateTarget,
	operation dborderowner.EffectOperation, body []byte,
) (CNPGCreateClientConfig, dborderowner.EffectOrder) {
	t.Helper()
	admission, _, _ := fixtureConfig(t, target, body, operation)
	plan, err := admission.ResolvePlan(t.Context(), target, admission.Writer)
	if err != nil {
		t.Fatal(err)
	}
	var reserved atomic.Bool
	return CNPGCreateClientConfig{
		Origin: server.URL, CAFile: cnpgCreateClientTestCA(t, server.Certificate()), Timeout: 3 * time.Second,
		ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo),
		Namespace:        target.NamespaceTarget, Writer: admission.Writer, ResolvePlan: admission.ResolvePlan,
		VerifyNamespace: admission.VerifyNamespace,
		ConfirmGuard: func(context.Context, NamespaceTarget, WriterIdentity) (time.Time, error) {
			return time.Now().Add(3 * time.Second), nil
		},
		Credentials: func(_ context.Context, namespace NamespaceTarget, writer WriterIdentity) (string, error) {
			if namespace != target.NamespaceTarget || writer != admission.Writer {
				t.Fatal("credential requested for a different native identity")
			}
			return cnpgCreateTestToken, nil
		},
		Reserve: func(_ context.Context, intent dborderowner.EffectIntent, attemptID string) error {
			if intent != plan.intent() || !jwsv1.ValidJTI(attemptID) {
				t.Fatal("reservation lost the exact approved intent or native attempt identifier")
			}
			if !reserved.CompareAndSwap(false, true) {
				return dborderowner.ErrConflict
			}
			return nil
		},
		Retire: func(context.Context, dborderowner.EffectIntent, string) error {
			t.Error("unexpected CNPG CREATE retirement")
			return dborderowner.ErrUnavailable
		},
	}, plan.Order
}

func cnpgCreateClientTestCA(t *testing.T, certificate *x509.Certificate) string {
	t.Helper()
	// The credential loader checks each physical directory component. A Go
	// test runner may set TMPDIR below a symlink or a group-writable checkout.
	directory, err := os.MkdirTemp("/tmp", "iori-cnpg-client-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	physical, err := filepath.EvalSymlinks(directory)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physical, "kubernetes-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedfile.Read(path, 16<<10, false); err != nil {
		t.Fatalf("CNPG client fixture CA failed the trusted-file check: %v", err)
	}
	return path
}

func cnpgCreateTestObject(t *testing.T, body []byte) []byte {
	t.Helper()
	object := jsonObject(body)
	meta := object["metadata"].(map[string]any)
	meta["uid"], meta["resourceVersion"] = uid(27), "438"
	created, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return created
}
