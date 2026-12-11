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
	streamReceivedData := make(chan bool, 1)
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
		streamReceivedData <- err == nil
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
		name                string
		hostNetwork         bool
		isolatedNetwork     bool
		replaced            bool
		preHandshakeChange  bool
		postHandshakeErrors []error
		cancelRead          bool
		reads               int
		forwarded           int
		wantStream          bool
	}{
		{name: "isolated sandbox", isolatedNetwork: true, reads: 2, forwarded: 1, wantStream: true},
		{name: "control plane reports host networking", hostNetwork: true, isolatedNetwork: true, reads: 1},
		{name: "runtime cannot prove isolated network", reads: 1},
		{name: "sandbox changed during upgrade", isolatedNetwork: true, replaced: true, reads: 2, forwarded: 1},
		{name: "parent change stabilizes before the handshake", isolatedNetwork: true,
			preHandshakeChange: true, reads: 3, forwarded: 1, wantStream: true},
		{name: "parent change stabilizes after the handshake", isolatedNetwork: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged}, reads: 3, forwarded: 1, wantStream: true},
		{name: "consecutive parent changes stabilize after the handshake", isolatedNetwork: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged, errParentResourceVersionChanged}, reads: 4, forwarded: 1, wantStream: true},
		{name: "parent version keeps changing throughout the bounded samples", isolatedNetwork: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged, errParentResourceVersionChanged, errParentResourceVersionChanged,
				errParentResourceVersionChanged}, reads: 5, forwarded: 1},
		{name: "pinned Pod identity changes during resample", isolatedNetwork: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged, ErrPodProvenanceMismatch}, reads: 3, forwarded: 1},
		{name: "sandbox changes despite a successful resample", isolatedNetwork: true, replaced: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged}, reads: 3, forwarded: 1},
		{name: "hard provenance mismatch is not retried", isolatedNetwork: true,
			postHandshakeErrors: []error{ErrPodProvenanceMismatch}, reads: 2, forwarded: 1},
		{name: "Kubernetes API failure is not retried", isolatedNetwork: true,
			postHandshakeErrors: []error{ErrUnavailable}, reads: 2, forwarded: 1},
		{name: "cancelled provenance is not retried", isolatedNetwork: true,
			postHandshakeErrors: []error{errParentResourceVersionChanged}, cancelRead: true, reads: 2, forwarded: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, pod := newRuntimeFixture()
			pod.HostNetwork = tc.hostNetwork
			query := provenanceQuery()
			query.Name, query.UID = pod.Name, pod.UID
			var reads, stageReads, forwards int
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var stageCtx context.Context
			relay := &SandboxRelay{
				provenance: relayProvenanceFunc(func(readCtx context.Context, got PodProvenanceQuery) (PodProvenance, error) {
					reads++
					stageReads++
					want := query
					if forwards > 0 {
						want.ResourceVersion = pod.ResourceVersion
					}
					if want != got {
						t.Fatal("relay changed the exact Pod query")
					}
					if stageReads == 1 {
						stageCtx = readCtx
					} else if readCtx != stageCtx {
						t.Fatal("resample used a different deadline context")
					}
					if forwards == 0 {
						if tc.preHandshakeChange && stageReads == 1 {
							return PodProvenance{}, errParentResourceVersionChanged
						}
						return PodProvenance{Pod: pod}, nil
					}
					if tc.cancelRead && stageReads == 1 {
						cancel()
					}
					if index := stageReads - 1; index < len(tc.postHandshakeErrors) {
						return PodProvenance{}, tc.postHandshakeErrors[index]
					}
					return PodProvenance{Pod: pod}, nil
				}),
				runtime: relayRuntimeFunc(func(_ context.Context, got Pod, name string) (RuntimeIdentity, error) {
					if name != testCRIName || got.UID != pod.UID {
						t.Fatal("relay changed the runtime target")
					}
					id := RuntimeIdentity{PodUID: pod.UID, ResourceVersion: pod.ResourceVersion, SandboxID: testSandboxID, podNetwork: tc.isolatedNetwork}
					if tc.replaced && forwards > 0 {
						id.SandboxID = strings.Repeat("c", 64)
					}
					return id, nil
				}),
				forward: relayPortForwardFunc(func(_ context.Context, req *cri.PortForwardRequest) (*cri.PortForwardResponse, error) {
					forwards++
					stageReads = 0
					if req.GetPodSandboxId() != testSandboxID || !slices.Equal(req.GetPort(), []int32{port}) {
						t.Fatal("relay forwarded outside the pinned sandbox or port")
					}
					return &cri.PortForwardResponse{Url: server.URL + "/portforward/relayTestToken"}, nil
				}),
				origin: origin, roots: roots, port: port, containerName: testCRIName,
				timeout: 3 * time.Second, provenanceTimeout: 2 * time.Second,
			}
			conn, got, err := relay.Open(ctx, query)
			if reads != tc.reads || forwards != tc.forwarded {
				t.Fatalf("provenance reads = %d, want %d; PortForward calls = %d, want %d", reads, tc.reads, forwards, tc.forwarded)
			}
			if !tc.wantStream {
				if conn != nil || got != (RuntimeIdentity{}) || !errors.Is(err, ErrSandboxIdentity) {
					t.Fatalf("uncertain sandbox returned a stream or identity: %+v, %v", got, err)
				}
				if tc.forwarded != 0 {
					select {
					case received := <-streamReceivedData:
						if received {
							t.Fatal("failed verification sent data to the sandbox")
						}
					case <-time.After(time.Second):
						t.Fatal("failed verification did not close the provisional stream")
					}
				}
				return
			}
			if err != nil || conn == nil || got.SandboxID != testSandboxID {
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
			if !<-streamReceivedData {
				t.Fatal("verified sandbox did not receive data")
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
