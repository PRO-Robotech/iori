// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type relayProvenanceFunc func(context.Context, PodProvenanceQuery) (PodProvenance, error)

func (f relayProvenanceFunc) Get(ctx context.Context, query PodProvenanceQuery) (PodProvenance, error) {
	return f(ctx, query)
}

type relayRuntimeFunc func(context.Context, Pod, string) (RuntimeIdentity, error)

func (f relayRuntimeFunc) Observe(ctx context.Context, pod Pod, name string) (RuntimeIdentity, error) {
	return f(ctx, pod, name)
}

func (relayRuntimeFunc) Close() error { return nil }

type relayPortForwardFunc func(context.Context, *cri.PortForwardRequest) (*cri.PortForwardResponse, error)

func (f relayPortForwardFunc) PortForward(ctx context.Context, request *cri.PortForwardRequest, _ ...grpc.CallOption) (*cri.PortForwardResponse, error) {
	return f(ctx, request)
}

func TestSandboxRelayRechecksIdentityBeforeExposingStream(t *testing.T) {
	const port = 8080
	upgrader := websocket.Upgrader{Subprotocols: []string{"v4.channel.k8s.io"}, CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for _, channel := range []byte{0, 1} {
			if err := conn.WriteMessage(websocket.BinaryMessage, []byte{channel, 0x90, 0x1f}); err != nil {
				return
			}
		}
		kind, request, err := conn.ReadMessage()
		if err == nil && kind == websocket.BinaryMessage && slices.Equal(request, []byte{0, 'p'}) {
			_ = conn.WriteMessage(websocket.BinaryMessage, []byte{0, 'o', 'k'})
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	origin, valid := sandboxStreamOrigin(server.URL)
	if !valid {
		t.Fatal("invalid local fixture origin")
	}
	for _, tc := range []struct {
		name            string
		hostNetwork     bool
		isolatedNetwork bool
		replaced        bool
		forwarded       int
	}{
		{name: "isolated sandbox", isolatedNetwork: true, forwarded: 1},
		{name: "control plane reports host networking", hostNetwork: true, isolatedNetwork: true},
		{name: "runtime cannot prove isolated network"},
		{name: "sandbox changed during upgrade", isolatedNetwork: true, replaced: true, forwarded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, pod := newRuntimeFixture()
			pod.HostNetwork = tc.hostNetwork
			query := provenanceQuery()
			query.Name, query.UID = pod.Name, pod.UID
			var reads, forwards int
			relay := &SandboxRelay{
				provenance: relayProvenanceFunc(func(_ context.Context, got PodProvenanceQuery) (PodProvenance, error) {
					reads++
					want := query
					if reads > 1 {
						want.ResourceVersion = pod.ResourceVersion
					}
					if want != got {
						t.Fatal("relay changed the exact Pod query")
					}
					return PodProvenance{Pod: pod}, nil
				}),
				runtime: relayRuntimeFunc(func(_ context.Context, got Pod, name string) (RuntimeIdentity, error) {
					if name != testCRIName || got.UID != pod.UID {
						t.Fatal("relay changed the runtime target")
					}
					id := RuntimeIdentity{PodUID: pod.UID, ResourceVersion: pod.ResourceVersion, SandboxID: testSandboxID, podNetwork: tc.isolatedNetwork}
					if tc.replaced && reads > 1 {
						id.SandboxID = strings.Repeat("c", 64)
					}
					return id, nil
				}),
				forward: relayPortForwardFunc(func(_ context.Context, req *cri.PortForwardRequest) (*cri.PortForwardResponse, error) {
					forwards++
					if req.GetPodSandboxId() != testSandboxID || !slices.Equal(req.GetPort(), []int32{port}) {
						t.Fatal("relay forwarded outside the pinned sandbox or port")
					}
					return &cri.PortForwardResponse{Url: server.URL + "/portforward/relayTestToken"}, nil
				}),
				origin: origin, roots: roots, port: port, containerName: testCRIName, timeout: 3 * time.Second,
			}
			conn, got, err := relay.Open(t.Context(), query)
			if forwards != tc.forwarded {
				t.Fatalf("PortForward calls = %d, want %d", forwards, tc.forwarded)
			}
			if tc.hostNetwork || !tc.isolatedNetwork || tc.replaced {
				if conn != nil || got != (RuntimeIdentity{}) || !errors.Is(err, ErrSandboxIdentity) {
					t.Fatalf("uncertain sandbox returned a stream or identity: %+v, %v", got, err)
				}
				return
			}
			if err != nil || conn == nil || got.SandboxID != testSandboxID || reads != 2 {
				t.Fatalf("read %d, returned identity %+v, err %v", reads, got, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write([]byte("p")); err != nil {
				t.Fatal(err)
			}
			var data [2]byte
			if _, err := io.ReadFull(conn, data[:]); err != nil || string(data[:]) != "ok" {
				t.Fatalf("sandbox stream reply = %q, err = %v", data, err)
			}
		})
	}
}

func TestRuntimeReaderDistinguishesNamespaceModes(t *testing.T) {
	for _, mode := range []cri.NamespaceMode{cri.NamespaceMode_POD, cri.NamespaceMode_NODE, cri.NamespaceMode_CONTAINER} {
		t.Run(mode.String(), func(t *testing.T) {
			fixture, pod := newRuntimeFixture()
			fixture.sandbox.Status.Linux = &cri.LinuxPodSandboxStatus{Namespaces: &cri.Namespace{
				Options: &cri.NamespaceOption{Network: mode},
			}}
			reader, err := NewRuntimeReader(serveRuntimeFixture(t, fixture))
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			identity, err := reader.Observe(t.Context(), pod, testCRIName)
			if err != nil || identity.podNetwork != (mode == cri.NamespaceMode_POD) {
				t.Fatalf("mode %s, exact Pod network = %t, err = %v", mode, identity.podNetwork, err)
			}
		})
	}
}
