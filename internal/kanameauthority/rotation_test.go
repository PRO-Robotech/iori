// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func TestScopedAuthoritiesReloadTrustAndClientPairs(t *testing.T) {
	old, next := newTestPeers(t, ""), newTestPeers(t, "")
	var serverTLS, registrationTLS, effectTLS atomic.Pointer[tls.Config]
	serverTLS.Store(old.server)
	registrationTLS.Store(old.registration.TLS)
	effectTLS.Store(old.exchange.TLS)
	start := startRotatingAuthority(t, &serverTLS, &registrationTLS, &effectTLS)
	start.check(t, 1)

	// A new CA on disk must retire the warmed connection to the old server.
	registrationTLS.Store(next.registration.TLS)
	effectTLS.Store(next.exchange.TLS)
	start.deny(t, 1)

	// An unreadable projection discards both current transports. Presenting a
	// client certificate from the wrong role must also fail closed.
	serverTLS.Store(next.server)
	registrationTLS.Store(next.exchange.TLS)
	effectTLS.Store(nil)
	start.deny(t, 1)

	registrationTLS.Store(next.registration.TLS)
	effectTLS.Store(next.exchange.TLS)
	start.check(t, 2)
}

func TestScopedAuthoritiesRenewOnlyClientCertificates(t *testing.T) {
	root := cutoffAuthorityRoot(t, 1, time.Now())
	roots := x509.NewCertPool()
	roots.AddCert(root.Leaf)
	var serverTLS, registrationTLS, effectTLS atomic.Pointer[tls.Config]
	serverTLS.Store(&tls.Config{ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		Certificates: []tls.Certificate{cutoffAuthorityLeaf(t, root, 2, fixtureOwnerURI, "127.0.0.1", x509.ExtKeyUsageServerAuth)}})
	registrationTLS.Store(authorityClientTLS(t, root, roots, 3, fixtureRegistrationURI))
	effectTLS.Store(authorityClientTLS(t, root, roots, 4, fixtureExchangeURI))
	start := startRotatingAuthority(t, &serverTLS, &registrationTLS, &effectTLS)
	start.check(t, 1)

	registrationTLS.Store(authorityClientTLS(t, root, roots, 5, fixtureRegistrationURI))
	effectTLS.Store(authorityClientTLS(t, root, roots, 6, fixtureExchangeURI))
	start.check(t, 2)
	if registration, effect := start.registrationSerial.Load(), start.effectSerial.Load(); registration != 5 || effect != 6 {
		t.Fatalf("Kaname observed registration and effect certificates %d and %d, want 5 and 6", registration, effect)
	}
}

func TestScopedAuthoritiesVerifyServerNameSPIFFEAndMutualTLS(t *testing.T) {
	for _, reason := range []string{"hostname", "SPIFFE", "client certificate request"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now().UTC()
			root := cutoffAuthorityRoot(t, 1, now)
			pool := x509.NewCertPool()
			pool.AddCert(root.Leaf)
			uri, host := fixtureOwnerURI, "127.0.0.1"
			clientAuth := tls.RequireAndVerifyClientCert
			switch reason {
			case "hostname":
				host = "localhost"
			case "SPIFFE":
				uri = "spiffe://test.invalid/kaname/other-role"
			case "client certificate request":
				clientAuth = tls.NoClientCert
			}
			var serverTLS, registrationTLS, effectTLS atomic.Pointer[tls.Config]
			serverTLS.Store(&tls.Config{RootCAs: pool, ClientCAs: pool, ClientAuth: clientAuth, Certificates: []tls.Certificate{
				cutoffAuthorityLeaf(t, root, 2, uri, host, x509.ExtKeyUsageServerAuth),
			}})
			registrationTLS.Store(authorityClientTLS(t, root, pool, 3, fixtureRegistrationURI))
			effectTLS.Store(authorityClientTLS(t, root, pool, 4, fixtureExchangeURI))
			start := startRotatingAuthority(t, &serverTLS, &registrationTLS, &effectTLS)
			start.deny(t, 0)
		})
	}
}

func TestScopedAuthoritiesRejectRetiredServerCAOnExistingConnections(t *testing.T) {
	now := time.Now().UTC()
	old, next := cutoffAuthorityRoot(t, 1, now), cutoffAuthorityRoot(t, 2, now)
	cutoff := now.Add(3 * time.Second).Truncate(time.Second)
	t.Setenv("IORI_SYSTEM_CA_ROTATION", fmt.Sprintf(`{"from":%q,"next":"%x","previous":"%x","until":%q}`,
		now.Add(-time.Second).Format(time.RFC3339), sha256.Sum256(next.Leaf.Raw), sha256.Sum256(old.Leaf.Raw), cutoff.Format(time.RFC3339)))
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: old.Leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Leaf.Raw})...)
	roots, err := ownerhttp.SystemRoots(bundle, now)
	if err != nil {
		t.Fatal(err)
	}
	server := func(ca tls.Certificate, serial int64) *tls.Config {
		return &tls.Config{ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
			Certificates: []tls.Certificate{cutoffAuthorityLeaf(t, ca, serial, fixtureOwnerURI, "127.0.0.1", x509.ExtKeyUsageServerAuth)}}
	}
	// Both clients already present the next leaf. Only the server's chain
	// can account for the approaching retirement of these connections.
	var serverTLS, registrationTLS, effectTLS atomic.Pointer[tls.Config]
	serverTLS.Store(server(old, 3))
	registrationTLS.Store(authorityClientTLS(t, next, roots, 4, fixtureRegistrationURI))
	effectTLS.Store(authorityClientTLS(t, next, roots, 5, fixtureExchangeURI))
	start := startRotatingAuthority(t, &serverTLS, &registrationTLS, &effectTLS)
	start.check(t, 1)
	<-time.After(time.Until(cutoff))
	start.deny(t, 1)

	serverTLS.Store(server(next, 6))
	roots, err = ownerhttp.SystemRoots(bundle, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registrationTLS.Store(authorityClientTLS(t, next, roots, 7, fixtureRegistrationURI))
	effectTLS.Store(authorityClientTLS(t, next, roots, 8, fixtureExchangeURI))
	start.check(t, 2)
}

type rotatingAuthorityFixture struct {
	registration                     *RegistrationClient
	effect                           *EffectReader
	query                            kanameregistry.Query
	registrations, effects           atomic.Int32
	registrationSerial, effectSerial atomic.Int64
}

func startRotatingAuthority(t *testing.T, serverTLS, registrationTLS, effectTLS *atomic.Pointer[tls.Config]) *rotatingAuthorityFixture {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	wire := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		config := serverTLS.Load().Clone()
		config.NextProtos = []string{"h2"}
		return config, nil
	}}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(wire)))
	t.Cleanup(server.Stop)
	fixture := &rotatingAuthorityFixture{query: registrationQuery()}
	descriptor := testDescriptorSet()
	files, err := protodesc.NewFiles(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	name := protoreflect.FullName(fixturePackage + ".InternalIAMService")
	desc, err := files.FindDescriptorByName(name)
	if err != nil {
		t.Fatal(err)
	}
	registrationMethod := desc.(protoreflect.ServiceDescriptor).Methods().ByName("CheckRegistration")
	checkMethod := iamv1.File_kaname_cloud_iam_v1_internal_iam_service_proto.Services().ByName("InternalIAMService").Methods().ByName("Check")
	server.RegisterService(&grpc.ServiceDesc{ServiceName: string(name), HandlerType: (*interface{})(nil),
		Methods: []grpc.MethodDesc{
			testMethod(registrationMethod, func(ctx context.Context, _, reply *dynamicpb.Message) error {
				assertCaller(t, ctx, fixtureRegistrationURI)
				fixture.registrationSerial.Store(testAuthoritySerial(ctx))
				fixture.registrations.Add(1)
				makeSnapshot(reply, fixture.query, time.Now().UTC())
				return nil
			}),
			testMethod(checkMethod, func(ctx context.Context, _, reply *dynamicpb.Message) error {
				assertCaller(t, ctx, fixtureExchangeURI)
				fixture.effectSerial.Store(testAuthoritySerial(ctx))
				fixture.effects.Add(1)
				set(reply, "allowed", protoreflect.ValueOfBool(true))
				return nil
			}),
		},
	}, struct{}{})
	go func() { _ = server.Serve(listener) }()
	peer := func(current *atomic.Pointer[tls.Config]) Peer {
		return Peer{Address: listener.Addr().String(), PeerURI: fixtureOwnerURI, ReadTLS: func() (*tls.Config, time.Time, error) {
			trust := current.Load()
			if trust == nil {
				return nil, time.Time{}, errTLS
			}
			return trust, trust.Certificates[0].Leaf.NotAfter, nil
		}}
	}
	fixture.registration, err = OpenRegistration(marshalTestDescriptor(t, descriptor), peer(registrationTLS))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.registration.Close() })
	fixture.effect, err = OpenEffectReader(peer(effectTLS))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.effect.Close() })
	return fixture
}

func testAuthoritySerial(ctx context.Context) int64 {
	if transport, ok := peer.FromContext(ctx); ok {
		if auth, ok := transport.AuthInfo.(credentials.TLSInfo); ok && len(auth.State.PeerCertificates) != 0 {
			return auth.State.PeerCertificates[0].SerialNumber.Int64()
		}
	}
	return 0
}

func (f *rotatingAuthorityFixture) check(t *testing.T, calls int32) {
	t.Helper()
	result, err := f.registration.CheckRegistration(t.Context(), f.query)
	if err != nil || result.Outcome != kanameregistry.Confirmed {
		t.Fatalf("registration outcome = %s, %v", result.Outcome, err)
	}
	if allowed, err := f.effect.CheckSubject(t.Context(), "user:alice", "iori_secret:ise-0123456789abcdefg", "v_readsecretvalue"); !allowed || err != nil {
		t.Fatalf("effect decision = %t, %v", allowed, err)
	}
	f.checkCalls(t, calls)
}

func (f *rotatingAuthorityFixture) deny(t *testing.T, calls int32) {
	t.Helper()
	result, err := f.registration.CheckRegistration(t.Context(), f.query)
	if result != (kanameregistry.Result{}) || !errors.Is(err, kanameregistry.ErrUnavailable) {
		t.Fatalf("untrusted registration returned = %v, %v", result, err)
	}
	if allowed, err := f.effect.CheckSubject(t.Context(), "user:alice", "iori_secret:ise-0123456789abcdefg", "v_readsecretvalue"); allowed || !errors.Is(err, access.ErrUnavailable) {
		t.Fatalf("untrusted effect returned = %t, %v", allowed, err)
	}
	f.checkCalls(t, calls)
}

func (f *rotatingAuthorityFixture) checkCalls(t *testing.T, want int32) {
	t.Helper()
	if registration, effects := f.registrations.Load(), f.effects.Load(); registration != want || effects != want {
		t.Fatalf("Kaname received %d registrations and %d effect decisions, want %d each", registration, effects, want)
	}
}

func cutoffAuthorityRoot(t *testing.T, serial int64, now time.Time) tls.Certificate {
	t.Helper()
	return newTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil)
}

func cutoffAuthorityLeaf(t *testing.T, root tls.Certificate, serial int64, uri, hostname string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	identity, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: root.Leaf.NotBefore, NotAfter: root.Leaf.NotAfter,
		URIs: []*url.URL{identity}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if addr := net.ParseIP(hostname); addr != nil {
		leaf.IPAddresses = []net.IP{addr}
	} else if hostname != "" {
		leaf.DNSNames = []string{hostname}
	}
	return newTestCertificate(t, leaf, &root)
}

func authorityClientTLS(t *testing.T, root tls.Certificate, pool *x509.CertPool, serial int64, uri string) *tls.Config {
	t.Helper()
	return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cutoffAuthorityLeaf(t, root, serial, uri, "", x509.ExtKeyUsageClientAuth)}}
}
