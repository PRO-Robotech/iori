// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func openAdminRegistrationTerminal(ctx context.Context, file *os.File) (io.Reader, func() error, error) {
	errEcho := errors.New("Cannot protect terminal echo. Use a protected input stream as described in iori admin register --help.")
	fd := int(file.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, nil, errEcho
	}
	protected := *original
	protected.Lflag &^= unix.ECHO | unix.ECHONL
	protected.Lflag |= unix.ICANON | unix.ISIG
	protected.Iflag &^= unix.IGNCR | unix.INLCR
	protected.Iflag |= unix.ICRNL | unix.IUTF8
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &protected); err != nil {
		return nil, nil, errEcho
	}
	restore := func() error {
		flushErr := unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
		return errors.Join(flushErr, unix.IoctlSetTermios(fd, unix.TCSETS, original))
	}
	active, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || active.Lflag&(unix.ECHO|unix.ECHONL) != 0 || active.Lflag&unix.ICANON == 0 {
		return nil, nil, errors.Join(errEcho, restore())
	}
	return adminRegistrationTerminal{ctx: ctx, file: file}, restore, nil
}

type adminRegistrationTerminal struct {
	ctx  context.Context
	file *os.File
}

func (t adminRegistrationTerminal) Read(buffer []byte) (int, error) {
	// The canonical terminal becomes readable after a full line, EOF or hangup.
	n, err := readAdminTerminal(t.ctx, t.file, buffer)
	if err != nil {
		return n, err
	}
	// Linux discards input after 4095 bytes of a canonical line. Fail closed
	// at the kernel limit so a truncated password can never be submitted.
	if n >= 4095 {
		clear(buffer[:n])
		return 0, errAdminSecretLine
	}
	if buffer[n-1] != '\n' {
		return n, io.EOF
	}
	return n, nil
}

func readAdminTerminal(ctx context.Context, file *os.File, buffer []byte) (int, error) {
	// Poll with a short deadline so the CLI can restore echo on cancellation.
	fds := []unix.PollFd{{Fd: int32(file.Fd()), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		ready, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) || err == nil && ready == 0 {
			continue
		}
		if err != nil {
			return 0, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n, err := unix.Read(int(fds[0].Fd), buffer)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
	return 0, ctx.Err()
}
