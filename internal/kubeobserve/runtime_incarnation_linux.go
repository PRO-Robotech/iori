// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

var runtimeIncarnation = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.][1-9][0-9]{0,9}[.][1-9][0-9]{0,19}$`)

func validRuntimeIncarnation(value string) bool {
	return runtimeIncarnation.MatchString(value)
}

func (cfg RuntimeConfig) dial(ctx context.Context) (net.Conn, error) {
	conn, err := dialRuntime(ctx, cfg.Socket, cfg.PeerUID)
	if err != nil || cfg.Incarnation == "" {
		return conn, err
	}
	actual, err := runtimeProcessIncarnation(conn)
	if err != nil || ctx.Err() != nil || actual != cfg.Incarnation {
		_ = conn.Close()
		return nil, ErrRuntimeUnavailable
	}
	return conn, nil
}

// DialPinnedRuntime opens a connection to the installed runtime incarnation.
// The caller supplies an already validated private Unix socket configuration.
func DialPinnedRuntime(ctx context.Context, config RuntimeConfig) (net.Conn, error) {
	if !validRuntimeIncarnation(config.Incarnation) {
		return nil, ErrRuntimeConfig
	}
	return config.dial(ctx)
}

// RuntimeIncarnation reads the kernel identity of the installed peer.
// Run on the node with the runtime's PID namespace and the host procfs.
func RuntimeIncarnation(ctx context.Context, config RuntimeConfig) (string, error) {
	conn, err := dialRuntime(ctx, config.Socket, config.PeerUID)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	value, err := runtimeProcessIncarnation(conn)
	if err != nil || ctx.Err() != nil || (config.Incarnation != "" && value != config.Incarnation) {
		return "", ErrRuntimeUnavailable
	}
	return value, nil
}

func runtimeProcessIncarnation(connection net.Conn) (string, error) {
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return "", ErrRuntimeUnavailable
	}
	socket, err := conn.SyscallConn()
	if err != nil {
		return "", ErrRuntimeUnavailable
	}
	var cred *unix.Ucred
	var optErr error
	err = socket.Control(func(fd uintptr) {
		cred, optErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || optErr != nil || cred == nil || cred.Pid <= 0 {
		return "", ErrRuntimeUnavailable
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", ErrRuntimeUnavailable
	}
	pid := strconv.Itoa(int(cred.Pid))
	stat, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return "", ErrRuntimeUnavailable
	}
	// comm is enclosed in parentheses and can include spaces or a closing
	// parenthesis. The remaining fields begin at proc stat field 3.
	line := string(stat)
	end := strings.LastIndexByte(line, ')')
	if !strings.HasPrefix(line, pid+" (") || end < len(pid)+2 {
		return "", ErrRuntimeUnavailable
	}
	fields := strings.Fields(line[end+1:])
	const startTime = 22 - 3
	if len(fields) <= startTime || fields[0] == "Z" || fields[0] == "X" {
		return "", ErrRuntimeUnavailable
	}
	identity := strings.TrimSpace(string(boot)) + "." + pid + "." + fields[startTime]
	if !validRuntimeIncarnation(identity) {
		return "", ErrRuntimeUnavailable
	}
	return identity, nil
}
