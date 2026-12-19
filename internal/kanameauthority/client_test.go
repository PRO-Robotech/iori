// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
)

const (
	fixtureOwnerURI        = "spiffe://test.invalid/kaname/owner"
	fixtureRegistrationURI = "spiffe://test.invalid/iori/registration"
	fixtureExchangeURI     = "spiffe://test.invalid/iori/vault-exchange"
	fixtureOriginal        = "fixture-original-access-token"
	fixtureGrant           = "aGVhZGVy.Y2xhaW1z.c2ln"
	fixtureSensitive       = "must never reach the caller"
)

func TestNativeOwnerMethodsUseDistinctMutualTLS(t *testing.T) {
	query := registrationQuery()
	sourceVersion, err := time.Parse(time.RFC3339, query.SourceVersion)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	expires := observed.Add(time.Minute).Truncate(time.Second)
	client := newTestAuthority(t, "", nil, func(ctx context.Context, request, reply *dynamicpb.Message) error {
		assertCaller(t, ctx, fixtureRegistrationURI)
		if request.Get(wireField(request, "trace_id")).String() != query.TraceID ||
			request.Get(wireField(request, "model_revision")).Int() != 57 ||
			request.Get(wireField(request, "model_digest")).String() != query.Model.Digest ||
			request.Get(wireField(request, "project_id")).String() != query.ProjectID {
			t.Error("registration comparison predicate changed on the wire")
		}
		if request.Get(wireField(request, "object")).String() == "project:"+query.ProjectID {
			if request.Has(wireField(request, "source_version")) || request.Has(wireField(request, "account_id")) ||
				request.Has(wireField(request, "ancestors")) {
				t.Error("project discovery sent extra comparison coordinates")
			}
			project := query
			project.Object = "project:" + query.ProjectID
			project.SourceVersion, project.Ancestors = "", []string{"account:" + query.AccountID}
			makeSnapshot(reply, project, observed)
			return nil
		}
		if request.Get(wireField(request, "object")).String() != query.Object ||
			request.Get(wireField(request, "account_id")).String() != query.AccountID ||
			!slices.Equal(wireStrings(request.Get(wireField(request, "ancestors")).List()), query.Ancestors) ||
			!readTestTime(request, "source_version").Equal(sourceVersion) {
			t.Error("exact registration coordinates changed on the wire")
		}
		makeSnapshot(reply, query, observed)
		return nil
	}, func(ctx context.Context, request, reply *dynamicpb.Message) error {
		assertCaller(t, ctx, fixtureExchangeURI)
		for key, want := range map[protoreflect.Name]string{
			"access_token": fixtureOriginal, "iori_metadata_jws": "metadata-jws", "vault_role_jws": "role-jws",
		} {
			if string(request.Get(wireField(request, key)).Bytes()) != want {
				t.Errorf("exchange field %s changed on the wire", key)
			}
		}
		writeGrant(reply, expires)
		return nil
	})
	ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "unrelated-bearer", "x-untrusted", "untrusted"))
	result, err := client.CheckRegistration(ctx, query)
	if err != nil || result.Outcome != kanameregistry.Confirmed || result.Snapshot == nil {
		t.Fatalf("registration did not return a confirmed snapshot: %v", err)
	}
	snapshot := result.Snapshot
	if snapshot.Object != query.Object || snapshot.AccountID != query.AccountID || snapshot.ProjectID != query.ProjectID ||
		!slices.Equal(snapshot.Ancestors, query.Ancestors) || snapshot.SourceVersion != query.SourceVersion ||
		snapshot.Model != query.Model || !snapshot.ObservedAt.Equal(observed) || !snapshot.Active || snapshot.HistoryComplete {
		t.Fatal("registration wire facts changed in the domain result")
	}
	project := kanameregistry.Query{Object: "project:" + query.ProjectID, ProjectID: query.ProjectID, Model: query.Model, TraceID: query.TraceID}
	result, err = client.CheckRegistration(ctx, project)
	if err != nil || result.Outcome != kanameregistry.Confirmed || result.Snapshot == nil ||
		result.Snapshot.AccountID != query.AccountID || result.Snapshot.SourceVersion != "" {
		t.Fatalf("project discovery did not resolve the account: %v", err)
	}
	grant, err := client.ExchangeVaultGrant(ctx, []byte(fixtureOriginal), access.VaultExchangeRequest{MetadataJWS: "metadata-jws", RoleJWS: "role-jws"})
	if err != nil || grant.JWT != fixtureGrant || !grant.ExpiresAt.Equal(expires) {
		t.Fatalf("exchange did not return the exact grant and expiration: %v", err)
	}
}

func TestRegistrationOwnerReplyFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*dynamicpb.Message)
		status     codes.Code
		outcome    kanameregistry.Outcome
		wantErr    error
		wantRecord bool
	}{
		{name: "unimplemented", status: codes.Unimplemented, wantErr: kanameregistry.ErrUnavailable},
		{name: "transport denial", status: codes.PermissionDenied, wantErr: kanameregistry.ErrPermissionDenied},
		{name: "application denial", change: onlyOutcome("PERMISSION_DENIED"), wantErr: kanameregistry.ErrPermissionDenied},
		{name: "unavailable", change: onlyOutcome("UNAVAILABLE"), wantErr: kanameregistry.ErrUnavailable},
		{name: "missing", change: onlyOutcome("MISSING_OR_MISMATCH"), outcome: kanameregistry.MissingOrMismatch},
		{name: "mismatch containing coordinates", change: func(reply *dynamicpb.Message) {
			setOutcome(reply, "MISSING_OR_MISMATCH")
		}, wantErr: kanameregistry.ErrUnavailable},
		{name: "positive without snapshot", change: onlyOutcome("CONFIRMED"), wantErr: kanameregistry.ErrUnavailable},
		{name: "other object", change: func(reply *dynamicpb.Message) {
			setWireString(snapshotOf(reply), "object", "iori_secret:another-secret")
		}, wantErr: kanameregistry.ErrUnavailable},
		{name: "missing observed time", change: func(reply *dynamicpb.Message) {
			snapshot := snapshotOf(reply)
			snapshot.Clear(wireField(snapshot, "observed_at"))
		}, wantErr: kanameregistry.ErrUnavailable},
		{name: "invalid observed time", change: func(reply *dynamicpb.Message) {
			writeTime(snapshotOf(reply), "observed_at", &timestamppb.Timestamp{Seconds: 1, Nanos: -1})
		}, wantErr: kanameregistry.ErrUnavailable},
		{name: "unrecognized outcome", change: func(reply *dynamicpb.Message) {
			reply.Set(wireField(reply, "outcome"), protoreflect.ValueOfEnum(101))
		}, wantErr: kanameregistry.ErrUnavailable},
		{name: "surplus reply data", change: putUnknownField, wantErr: kanameregistry.ErrUnavailable},
		{name: "never registered with complete history", change: func(reply *dynamicpb.Message) {
			setNeverRegistered(reply)
			snapshot := snapshotOf(reply)
			snapshot.Set(wireField(snapshot, "history_complete"), protoreflect.ValueOfBool(true))
		}, outcome: kanameregistry.NeverRegistered, wantRecord: true},
		{name: "never registered without complete history", change: setNeverRegistered, wantErr: kanameregistry.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := registrationQuery()
			client := newTestAuthority(t, "", nil, func(_ context.Context, _, reply *dynamicpb.Message) error {
				if tc.status != codes.OK {
					return status.Error(tc.status, fixtureSensitive)
				}
				makeSnapshot(reply, query, time.Now().UTC())
				tc.change(reply)
				return nil
			}, nil)
			result, err := client.CheckRegistration(t.Context(), query)
			if !errors.Is(err, tc.wantErr) || (err != nil && err.Error() != tc.wantErr.Error()) ||
				result.Outcome != tc.outcome || (result.Snapshot != nil) != tc.wantRecord {
				t.Fatalf("unexpected registration result: outcome=%s snapshot=%t error=%v", result.Outcome, result.Snapshot != nil, err)
			}
		})
	}
}

func TestRegistrationPreservesExactKanameVersion(t *testing.T) {
	query := registrationQuery()
	version, err := time.Parse(time.RFC3339, query.SourceVersion)
	if err != nil {
		t.Fatal(err)
	}
	version = version.Add(123456 * time.Microsecond)
	query.SourceVersion = version.Format(time.RFC3339Nano)
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"exact", 0},
		{"next microsecond", time.Microsecond},
		{"sub-microsecond", time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestAuthority(t, "", nil, func(ctx context.Context, request, reply *dynamicpb.Message) error {
				assertCaller(t, ctx, fixtureRegistrationURI)
				if sent := readTestTime(request, "source_version"); !sent.Equal(version) {
					t.Errorf("source version on the wire = %s, want %s", sent, version)
				}
				makeSnapshot(reply, query, time.Now().UTC())
				writeTime(snapshotOf(reply), "source_version", timestamppb.New(version.Add(tc.offset)))
				return nil
			}, nil)
			result, err := client.CheckRegistration(t.Context(), query)
			if tc.offset == 0 {
				if err != nil || result.Outcome != kanameregistry.Confirmed || result.Snapshot == nil ||
					result.Snapshot.SourceVersion != query.SourceVersion {
					t.Fatalf("exact registration version = %+v, %v", result, err)
				}
			} else if result != (kanameregistry.Result{}) || !errors.Is(err, kanameregistry.ErrUnavailable) {
				t.Fatalf("different registration version accepted: %+v, %v", result, err)
			}
		})
	}
}

func TestNativeRegistrationRequiresCreatorWitness(t *testing.T) {
	for _, test := range []struct {
		name      string
		creator   string
		witness   bool
		confirmed bool
	}{
		{name: "requested and present", creator: "user:usr-example", witness: true, confirmed: true},
		{name: "old successful reply", creator: "user:usr-example"},
		{name: "unsolicited creator witness", witness: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := registrationQuery()
			query.ExpectedNativeCreator = test.creator
			client := newTestAuthority(t, "", nil, func(_ context.Context, request, reply *dynamicpb.Message) error {
				got := request.Get(wireField(request, "expected_native_creator_subject_id")).String()
				if got != test.creator {
					t.Errorf("expected creator = %q, want %q", got, test.creator)
				}
				makeSnapshot(reply, query, time.Now().UTC())
				if test.witness {
					snapshot := snapshotOf(reply)
					snapshot.Set(wireField(snapshot, "native_creator_matched"), protoreflect.ValueOfBool(true))
				}
				return nil
			}, nil)
			got, err := client.CheckRegistration(t.Context(), query)
			if test.confirmed {
				if err != nil || got.Outcome != kanameregistry.Confirmed || got.Snapshot == nil || !got.Snapshot.NativeCreatorMatched {
					t.Fatalf("native creator was not confirmed: %+v, %v", got, err)
				}
			} else if !errors.Is(err, kanameregistry.ErrUnavailable) || got.Snapshot != nil {
				t.Fatalf("unproven native creator accepted: %+v, %v", got, err)
			}
		})
	}
}

func TestVaultExchangeOwnerReplyFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status codes.Code
		change func(*dynamicpb.Message)
		want   error
	}{
		{name: "revoked original", status: codes.Unauthenticated, want: access.ErrUnauthenticated},
		{name: "denied operation", status: codes.PermissionDenied, want: access.ErrVaultExchangeDenied},
		{name: "invalid proofs", status: codes.InvalidArgument, want: access.ErrUnavailable},
		{name: "unimplemented", status: codes.Unimplemented, want: access.ErrUnavailable},
		{name: "empty grant", change: func(reply *dynamicpb.Message) {
			reply.Clear(wireField(reply, "grant_jwt"))
		}, want: access.ErrUnavailable},
		{name: "noncompact grant", change: func(reply *dynamicpb.Message) {
			setWireString(reply, "grant_jwt", fixtureSensitive)
		}, want: access.ErrUnavailable},
		{name: "oversized grant", change: func(reply *dynamicpb.Message) {
			setWireString(reply, "grant_jwt", strings.Repeat("a", 64<<10)+".YWJj.YWJj")
		}, want: access.ErrUnavailable},
		{name: "missing expiry", change: func(reply *dynamicpb.Message) {
			reply.Clear(wireField(reply, "expires_at"))
		}, want: access.ErrUnavailable},
		{name: "expired", change: func(reply *dynamicpb.Message) {
			writeTime(reply, "expires_at", timestamppb.New(time.Now().Add(-time.Second).Truncate(time.Second)))
		}, want: access.ErrUnavailable},
		{name: "surplus reply data", change: putUnknownField, want: access.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestAuthority(t, "", nil, nil, func(_ context.Context, _, reply *dynamicpb.Message) error {
				if tc.status != codes.OK {
					return status.Error(tc.status, fixtureSensitive)
				}
				writeGrant(reply, time.Now().Add(time.Minute).Truncate(time.Second))
				tc.change(reply)
				return nil
			})
			grant, err := client.ExchangeVaultGrant(t.Context(), []byte(fixtureOriginal), access.VaultExchangeRequest{MetadataJWS: "metadata-jws", RoleJWS: "role-jws"})
			if !errors.Is(err, tc.want) || err.Error() != tc.want.Error() || grant != (access.VaultExchangeResponse{}) {
				t.Fatalf("unexpected exchange class or nonempty result: error=%v", err)
			}
		})
	}
}

func TestOpenRejectsUnsafePeerConfiguration(t *testing.T) {
	data := marshalTestDescriptor(t, testDescriptorSet())
	for _, tc := range []struct {
		name   string
		change func(*testPeers)
	}{
		{name: "no CA roots", change: func(p *testPeers) { p.exchange.TLS.RootCAs = nil }},
		{name: "insecure skip verify", change: func(p *testPeers) { p.exchange.TLS.InsecureSkipVerify = true }},
		{name: "shared client credential", change: func(p *testPeers) { p.exchange.TLS.Certificates = p.registration.TLS.Certificates }},
		{name: "server name override", change: func(p *testPeers) { p.exchange.TLS.ServerName = "different.invalid" }},
		{name: "non-native target", change: func(p *testPeers) { p.exchange.Address = "https://localhost:443" }},
		{name: "unbound URI", change: func(p *testPeers) { p.exchange.PeerURI = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := newTestPeers(t, "")
			tc.change(&peers)
			client, err := Open(data, peers.registration, peers.exchange, fixtureIssuerMethod)
			if err == nil || client != nil {
				t.Fatal("unsafe peer configuration opened authority clients")
			}
		})
	}
}

func TestOwnerCertificatePinPreventsRPC(t *testing.T) {
	for _, tc := range []struct{ name, certHost, peerURI string }{
		{name: "wrong URI", peerURI: "spiffe://test.invalid/kaname/different-owner"},
		{name: "wrong host", certHost: "different.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestAuthority(t, tc.certHost, func(p *testPeers) {
				if tc.peerURI != "" {
					p.exchange.PeerURI = tc.peerURI
				}
			}, nil, func(_ context.Context, _, reply *dynamicpb.Message) error {
				t.Error("exchange reached a peer with the wrong identity")
				writeGrant(reply, time.Now().Add(time.Minute).Truncate(time.Second))
				return nil
			})
			grant, err := client.ExchangeVaultGrant(t.Context(), []byte(fixtureOriginal), access.VaultExchangeRequest{MetadataJWS: "metadata-jws", RoleJWS: "role-jws"})
			if err != access.ErrUnavailable || grant != (access.VaultExchangeResponse{}) {
				t.Fatalf("unverified certificate returned an exchange result: %v", err)
			}
		})
	}
}

func TestOwnerWithoutClientCertificateRequestCannotReceiveGrantExchange(t *testing.T) {
	client := newTestAuthority(t, "", func(p *testPeers) {
		p.server.ClientAuth = tls.NoClientCert
	}, nil, func(_ context.Context, _, reply *dynamicpb.Message) error {
		t.Error("exchange reached a listener that did not request a client certificate")
		writeGrant(reply, time.Now().Add(time.Minute).Truncate(time.Second))
		return nil
	})
	grant, err := client.ExchangeVaultGrant(t.Context(), []byte(fixtureOriginal), access.VaultExchangeRequest{MetadataJWS: "metadata-jws", RoleJWS: "role-jws"})
	if err != access.ErrUnavailable || grant != (access.VaultExchangeResponse{}) {
		t.Fatalf("listener without mutual TLS returned an exchange result: %v", err)
	}
}

func TestExpiredCertificateClosesEstablishedConnection(t *testing.T) {
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn := boundConnection(local, time.Now().Add(35*time.Millisecond))
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("established connection did not close at expiry: %v", err)
	}
	if n, err := conn.Write([]byte("cannot be delivered after expiry")); n != 0 || err != errTLS {
		t.Fatalf("expired transport admitted another write: %d, %v", n, err)
	}
}

func TestClientCredentialExpiresWithEarliestPresentedCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	root := newTestCertificate(t, rootTemplate, nil)
	issuerTemplate := *rootTemplate
	issuerTemplate.SerialNumber = big.NewInt(2)
	issuerTemplate.NotAfter = now.Add(10 * time.Minute)
	issuer := newTestCertificate(t, &issuerTemplate, &root)
	client := newTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: rootTemplate.NotBefore, NotAfter: now.Add(30 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{{Scheme: "spiffe", Host: "test.invalid", Path: "/iori/vault-exchange"}},
	}, &issuer)
	client.Certificate = append(client.Certificate, issuer.Certificate[0], root.Certificate[0])
	_, expires, err := clientKeyPair(client, fixtureOwnerURI)
	if err != nil || !expires.Equal(issuer.Leaf.NotAfter) {
		t.Fatalf("client expiry %v does not follow the presented intermediate: %v", expires, err)
	}
	client.Certificate[1] = []byte("invalid intermediate")
	if _, _, err := clientKeyPair(client, fixtureOwnerURI); err != errPeer {
		t.Fatalf("malformed intermediate was accepted: %v", err)
	}
}

func TestRegistrationHonorsCallerDeadline(t *testing.T) {
	query := registrationQuery()
	client := newTestAuthority(t, "", nil, func(ctx context.Context, _, reply *dynamicpb.Message) error {
		<-ctx.Done()
		makeSnapshot(reply, query, time.Now().UTC())
		return nil
	}, nil)
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	result, err := client.CheckRegistration(ctx, query)
	returnedAt := time.Now()
	if result != (kanameregistry.Result{}) || err != kanameregistry.ErrUnavailable {
		t.Fatalf("zero result=%t, error=%v", result == (kanameregistry.Result{}), err)
	}
	// The peer's gRPC deadline can fire before the local context timer runs.
	// Check the return time before waiting for the local cancellation signal.
	if returnedAt.Before(deadline) || returnedAt.Sub(started) >= callTimeout {
		t.Fatalf("call took %s, caller budget %s, owner timeout %s", returnedAt.Sub(started), deadline.Sub(started), callTimeout)
	}
	select {
	case <-ctx.Done():
		if ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("caller context ended with %v", ctx.Err())
		}
	case <-time.After(time.Until(started.Add(callTimeout))):
		t.Fatal("caller context did not expire within the owner timeout")
	}
}

func TestRegistrationClientRequiresVerifiedOwnerSnapshot(t *testing.T) {
	query := registrationQuery()
	for _, tc := range []struct {
		name   string
		change testPeerConfig
		handle testRPC
		want   kanameregistry.Outcome
	}{
		{name: "exact verified snapshot", handle: func(ctx context.Context, _, reply *dynamicpb.Message) error {
			assertCaller(t, ctx, fixtureRegistrationURI)
			makeSnapshot(reply, query, time.Now().UTC())
			return nil
		}, want: kanameregistry.Confirmed},
		{name: "positive without snapshot", handle: func(_ context.Context, _, reply *dynamicpb.Message) error {
			setOutcome(reply, "CONFIRMED")
			return nil
		}},
		{name: "wrong owner URI", change: func(peers *testPeers) {
			peers.registration.PeerURI = "spiffe://test.invalid/kaname/different-owner"
		}},
		{name: "method not served"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := newTestPeers(t, "")
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			peers.registration.Address = listener.Addr().String()
			handle := tc.handle
			if tc.change != nil {
				tc.change(&peers)
				handle = func(_ context.Context, _, reply *dynamicpb.Message) error {
					t.Error("registration reached an unverified owner")
					makeSnapshot(reply, query, time.Now().UTC())
					return nil
				}
			}
			set := testDescriptorSet()
			set.File[0].Service[0].Method = set.File[0].Service[0].Method[:1]
			set.File[0].MessageType = set.File[0].MessageType[:3]
			serveTestAuthority(t, listener, peers.server, set, handle, nil)

			client, err := OpenRegistration(marshalTestDescriptor(t, set), peers.registration)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			ctx := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "unrelated-bearer"))
			result, err := client.CheckRegistration(ctx, query)
			if tc.want == kanameregistry.Confirmed {
				if err != nil || result.Outcome != tc.want || result.Snapshot == nil || result.Snapshot.Object != query.Object {
					t.Fatalf("expected the exact registration snapshot, got %+v, %v", result, err)
				}
			} else if result != (kanameregistry.Result{}) || err != kanameregistry.ErrUnavailable {
				t.Fatalf("unverified registration returned a result: %+v, %v", result, err)
			}
		})
	}
}

func TestRegistrationClientWithoutConnectionFailsClosed(t *testing.T) {
	for _, client := range []*RegistrationClient{nil, {}} {
		var reader kanameregistry.Reader = client
		if result, err := reader.CheckRegistration(t.Context(), registrationQuery()); result != (kanameregistry.Result{}) || err != kanameregistry.ErrUnavailable {
			t.Fatalf("uninitialized registration client returned a result: %+v, %v", result, err)
		}
		var closer io.Closer = client
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

type testPeerConfig func(*testPeers)
type testRPC func(context.Context, *dynamicpb.Message, *dynamicpb.Message) error

func newTestAuthority(t *testing.T, certHost string, change testPeerConfig, registration, exchange testRPC) *Clients {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	peers := newTestPeers(t, certHost)
	peers.registration.Address, peers.exchange.Address = listener.Addr().String(), listener.Addr().String()
	if change != nil {
		change(&peers)
	}
	set := testDescriptorSet()
	serveTestAuthority(t, listener, peers.server, set, registration, exchange)
	client, err := Open(marshalTestDescriptor(t, set), peers.registration, peers.exchange, fixtureIssuerMethod)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func serveTestAuthority(t *testing.T, listener net.Listener, serverTLS *tls.Config, set *descriptorpb.FileDescriptorSet, registration, exchange testRPC) {
	t.Helper()
	files, err := protodesc.NewFiles(set)
	if err != nil {
		t.Fatal(err)
	}
	const serviceName = fixturePackage + ".InternalIAMService"
	descriptor, err := files.FindDescriptorByName(serviceName)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	methods := descriptor.(protoreflect.ServiceDescriptor).Methods()
	mounted := []grpc.MethodDesc{}
	if registration != nil {
		mounted = append(mounted, testMethod(methods.ByName("CheckRegistration"), registration))
	}
	if exchange != nil {
		mounted = append(mounted, testMethod(methods.ByName("ExchangeVaultGrant"), exchange))
	}
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: serviceName, HandlerType: (*interface{})(nil), Methods: mounted,
	}, struct{}{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
}

func testMethod(method protoreflect.MethodDescriptor, handle testRPC) grpc.MethodDesc {
	return grpc.MethodDesc{MethodName: string(method.Name()), Handler: func(_ any, ctx context.Context, decode func(any) error,
		_ grpc.UnaryServerInterceptor) (any, error) {
		request, reply := dynamicpb.NewMessage(method.Input()), dynamicpb.NewMessage(method.Output())
		if err := decode(request); err != nil {
			return nil, err
		}
		if err := handle(ctx, request, reply); err != nil {
			return nil, err
		}
		return reply, nil
	}}
}

type testPeers struct {
	registration Peer
	exchange     Peer
	server       *tls.Config
}

func newTestPeers(t *testing.T, certHost string) testPeers {
	t.Helper()
	if certHost == "" {
		certHost = "127.0.0.1"
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	ca := newTestCertificate(t, caTemplate, nil)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)
	issue := func(serial int64, uri string, usage x509.ExtKeyUsage, host string) tls.Certificate {
		identity, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, URIs: []*url.URL{identity},
		}
		if addr := net.ParseIP(host); addr != nil {
			template.IPAddresses = []net.IP{addr}
		} else if host != "" {
			template.DNSNames = []string{host}
		}
		return newTestCertificate(t, template, &ca)
	}
	client := func(serial int64, uri string) Peer {
		return Peer{Address: "127.0.0.1:1", PeerURI: fixtureOwnerURI, TLS: &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{issue(serial, uri, x509.ExtKeyUsageClientAuth, "")},
		}}
	}
	return testPeers{
		registration: client(2, fixtureRegistrationURI), exchange: client(3, fixtureExchangeURI),
		server: &tls.Config{ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{issue(4, fixtureOwnerURI, x509.ExtKeyUsageServerAuth, certHost)}},
	}
}

func newTestCertificate(t *testing.T, template *x509.Certificate, parent *tls.Certificate) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, signingKey := template, private
	if parent != nil {
		issuer, signingKey = parent.Leaf, parent.PrivateKey.(ed25519.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}
}

func assertCaller(t *testing.T, ctx context.Context, wantURI string) {
	t.Helper()
	p, ok := peer.FromContext(ctx)
	if !ok {
		t.Error("owner did not observe a mutually authenticated peer")
		return
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.PeerCertificates) == 0 ||
		len(tlsInfo.State.PeerCertificates[0].URIs) != 1 || tlsInfo.State.PeerCertificates[0].URIs[0].String() != wantURI {
		t.Error("owner did not observe the dedicated verified caller URI")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("authorization")) != 0 || len(md.Get("x-untrusted")) != 0 {
		t.Error("outgoing context metadata reached the owner")
	}
}

func registrationQuery() kanameregistry.Query {
	return kanameregistry.Query{
		Object: "iori_secret:ise-0123456789abcdefg", AccountID: "account-fixture", ProjectID: "project-fixture",
		Ancestors:     []string{"iori_environment:env-fixture", "iori_application:app-fixture", "project:project-fixture", "account:account-fixture"},
		SourceVersion: "2026-01-02T03:04:05Z", TraceID: "fixture-trace",
		Model: kanameregistry.ModelPin{Revision: "57", Digest: "sha256:" + strings.Repeat("a", 64)},
	}
}

func wireField(message protoreflect.Message, name protoreflect.Name) protoreflect.FieldDescriptor {
	return message.Descriptor().Fields().ByName(name)
}

func setWireString(message protoreflect.Message, name protoreflect.Name, value string) {
	message.Set(wireField(message, name), protoreflect.ValueOfString(value))
}

func putUnknownField(message *dynamicpb.Message) {
	unknown := protowire.AppendTag(nil, 101, protowire.BytesType)
	message.SetUnknown(protowire.AppendString(unknown, fixtureSensitive))
}

func wireStrings(list protoreflect.List) []string {
	values := make([]string, 0, list.Len())
	for i := range list.Len() {
		values = append(values, list.Get(i).String())
	}
	return values
}

func writeTime(message protoreflect.Message, name protoreflect.Name, value *timestamppb.Timestamp) {
	message.Set(wireField(message, name), protoreflect.ValueOfMessage(value.ProtoReflect()))
}

func readTestTime(message protoreflect.Message, name protoreflect.Name) time.Time {
	value := message.Get(wireField(message, name)).Message()
	return time.Unix(value.Get(wireField(value, "seconds")).Int(), value.Get(wireField(value, "nanos")).Int()).UTC()
}

func setOutcome(reply *dynamicpb.Message, name string) {
	field := wireField(reply, "outcome")
	value := field.Enum().Values().ByName(protoreflect.Name("REGISTRATION_OUTCOME_" + name))
	reply.Set(field, protoreflect.ValueOfEnum(value.Number()))
}

func onlyOutcome(name string) func(*dynamicpb.Message) {
	return func(reply *dynamicpb.Message) {
		reply.Clear(wireField(reply, "snapshot"))
		setOutcome(reply, name)
	}
}

func snapshotOf(reply *dynamicpb.Message) protoreflect.Message {
	return reply.Mutable(wireField(reply, "snapshot")).Message()
}

func makeSnapshot(reply *dynamicpb.Message, query kanameregistry.Query, observed time.Time) {
	setOutcome(reply, "CONFIRMED")
	snapshot := snapshotOf(reply)
	setWireString(snapshot, "object", query.Object)
	setWireString(snapshot, "account_id", query.AccountID)
	setWireString(snapshot, "project_id", query.ProjectID)
	setWireString(snapshot, "model_digest", query.Model.Digest)
	snapshot.Set(wireField(snapshot, "model_revision"), protoreflect.ValueOfInt64(57))
	list := snapshot.Mutable(wireField(snapshot, "ancestors")).List()
	for _, ancestor := range query.Ancestors {
		list.Append(protoreflect.ValueOfString(ancestor))
	}
	if query.SourceVersion != "" {
		source, _ := time.Parse(time.RFC3339, query.SourceVersion)
		writeTime(snapshot, "source_version", timestamppb.New(source))
	}
	writeTime(snapshot, "observed_at", timestamppb.New(observed))
	snapshot.Set(wireField(snapshot, "active"), protoreflect.ValueOfBool(true))
}

func setNeverRegistered(reply *dynamicpb.Message) {
	setOutcome(reply, "NEVER_REGISTERED")
	snapshot := snapshotOf(reply)
	snapshot.Set(wireField(snapshot, "active"), protoreflect.ValueOfBool(false))
}

func writeGrant(reply *dynamicpb.Message, expires time.Time) {
	setWireString(reply, "grant_jwt", fixtureGrant)
	writeTime(reply, "expires_at", timestamppb.New(expires))
}
