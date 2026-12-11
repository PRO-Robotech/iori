// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	launcherPath      = "/opt/iori-launch-bin/iori-launch"
	maxOCIState       = 64 << 10
	maxRegistration   = 512
	registrationLimit = 10 * time.Second
)

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type ociState struct {
	OCIVersion  string `json:"ociVersion"`
	ID          string `json:"id"`
	Status      string `json:"status"`
	PID         uint32 `json:"pid"`
	Bundle      string `json:"bundle"`
	Annotations struct {
		SandboxID     string          `json:"io.kubernetes.cri.sandbox-id"`
		PodUID        kubeobserve.UID `json:"io.kubernetes.cri.sandbox-uid"`
		ContainerType string          `json:"io.kubernetes.cri.container-type"`
		ContainerName string          `json:"io.kubernetes.cri.container-name"`
	} `json:"annotations"`
}

type registration struct {
	ContainerID string          `json:"containerId"`
	SandboxID   string          `json:"sandboxId"`
	PodUID      kubeobserve.UID `json:"podUid"`
	HostPID     uint32          `json:"hostPid"`
}

func (r registration) valid() bool {
	return hexDigest.MatchString(r.ContainerID) && hexDigest.MatchString(r.SandboxID) &&
		r.ContainerID != r.SandboxID && jwsv1.ValidID(string(r.PodUID)) &&
		r.HostPID > 1 && r.HostPID < 1<<30
}

// Register is the trusted runc createRuntime hook. It forwards the app task
// identity while runc still holds that task before its first exec.
func Register(ctx context.Context, socket, bundleRoot string, input io.Reader) error {
	if os.Geteuid() != 0 || !validSocket(socket) || !absolutePath(bundleRoot) {
		return errors.New("invalid OCI exec registration configuration")
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxOCIState+1))
	var state ociState
	if err != nil || len(raw) > maxOCIState || json.Unmarshal(raw, &state) != nil ||
		state.OCIVersion == "" || (state.Status != "creating" && state.Status != "created") ||
		!hexDigest.MatchString(state.ID) || state.PID <= 1 || state.PID >= 1<<30 ||
		state.Bundle != filepath.Join(bundleRoot, state.ID) {
		return errors.New("invalid OCI exec registration state")
	}
	annotations := state.Annotations
	if !hexDigest.MatchString(annotations.SandboxID) || !jwsv1.ValidID(string(annotations.PodUID)) {
		return errors.New("missing runtime sandbox identity")
	}
	if annotations.ContainerType == "sandbox" && annotations.SandboxID == state.ID && annotations.ContainerName == "" {
		return nil
	}
	if annotations.ContainerType != "container" || annotations.SandboxID == state.ID {
		return errors.New("unexpected OCI exec registration task")
	}
	switch annotations.ContainerName {
	case "iori-launch-init", "vault-agent-init", workloaddelivery.ContainerName:
		return nil
	case "app":
	default:
		return errors.New("unknown OCI exec registration container")
	}

	ctx, cancel := context.WithTimeout(ctx, registrationLimit)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unixpacket", socket)
	if err != nil {
		return fmt.Errorf("connect to exec observer: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	packet := conn.(*net.UnixConn)
	deadline, _ := ctx.Deadline()
	if err := packet.SetDeadline(deadline); err != nil {
		return err
	}
	if err := requireRootPeer(packet); err != nil {
		return err
	}
	request := registration{state.ID, annotations.SandboxID, annotations.PodUID, state.PID}
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if n, err := packet.Write(body); err != nil || n != len(body) {
		return errors.New("send exec registration")
	}
	var ack [8]byte
	n, _, flags, _, err := packet.ReadMsgUnix(ack[:], nil)
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || string(ack[:n]) != "ok" || ctx.Err() != nil {
		return errors.New("exec registration was not acknowledged")
	}
	return nil
}

func absolutePath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && len(path) <= 4096 &&
		filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

func validSocket(path string) bool {
	return len(path) <= 107 && absolutePath(path)
}

func listenPrivate(path string) (*net.UnixListener, error) {
	dir, err := trustedfile.OpenDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var stat unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &stat) != nil || stat.Uid != 0 || stat.Mode != unix.S_IFDIR|0700 {
		return nil, errors.New("exec observer requires a root-owned private socket directory")
	}
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func requireRootPeer(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || peerErr != nil || peer == nil || peer.Uid != 0 || peer.Pid <= 0 {
		return errors.New("untrusted exec registration peer")
	}
	return nil
}
