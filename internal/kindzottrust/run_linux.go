// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindzottrust

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	trustDirectory  = "/trust"
	outputDirectory = "/run/iori-zot-trust"
	issuerFile      = "ca.crt"
	rootFile        = "root.crt"
	outputMode      = 0o444
	maxCertBytes    = 64 << 10
)

// Run synchronizes the Zot trust anchor to the Kind node or checks the publication.
func Run(ctx context.Context, args []string) error {
	if len(args) != 1 || (args[0] != "sync" && args[0] != "ready") {
		return errors.New("expected kind-zot-trust sync or ready")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	output, err := openOutput(outputDirectory)
	if err != nil {
		return err
	}
	defer output.Close()

	if args[0] == "ready" {
		return checkReady(trustDirectory, output, time.Now())
	}
	syncLoop(ctx, trustDirectory, output, 2*time.Second)
	return nil
}

func openOutput(path string) (*os.Root, error) {
	const failure = "Zot trust output directory must be owned by the publisher and writable only by its owner"
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !publisherOwned(info) || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New(failure)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open Zot trust output directory: %w", err)
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || !publisherOwned(actual) || actual.Mode().Perm()&0o022 != 0 {
		root.Close()
		return nil, errors.New(failure)
	}
	return root, nil
}

func publisherOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func syncLoop(ctx context.Context, trustPath string, output *os.Root, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		// A missing or incomplete projection leaves the last verified CA available.
		_ = syncOnce(trustPath, output, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func syncOnce(trustPath string, output *os.Root, now time.Time) error {
	expected, err := readProjection(trustPath, now)
	if err != nil {
		return err
	}
	if publicationMatches(output, expected) {
		return nil
	}
	return publish(output, expected)
}

func checkReady(trustPath string, output *os.Root, now time.Time) error {
	expected, err := readProjection(trustPath, now)
	if err != nil {
		return err
	}
	if !publicationMatches(output, expected) {
		return errors.New("published Zot trust does not match the verified projection")
	}
	return nil
}

func readProjection(path string, now time.Time) ([]byte, error) {
	trust, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("open Zot trust projection: %w", err)
	}
	defer trust.Close()
	issuer, err := readCertificate(trust, issuerFile, false)
	if err != nil {
		return nil, err
	}
	root, err := readCertificate(trust, rootFile, false)
	if err != nil {
		return nil, err
	}
	return verifyTrust(issuer, root, now)
}

func publicationMatches(output *os.Root, expected []byte) bool {
	current, err := readCertificate(output, issuerFile, true)
	return err == nil && bytes.Equal(current, expected)
}

func readCertificate(root *os.Root, name string, published bool) ([]byte, error) {
	flags := os.O_RDONLY | unix.O_NONBLOCK
	if published {
		flags |= unix.O_NOFOLLOW
	}
	file, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("open Zot trust %s: %w", name, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat Zot trust %s: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxCertBytes {
		return nil, fmt.Errorf("invalid Zot trust file %s", name)
	}
	if published && (!publisherOwned(info) || info.Mode().Perm() != outputMode || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		return nil, fmt.Errorf("invalid published Zot trust permissions for %s", name)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxCertBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Zot trust %s: %w", name, err)
	}
	if len(raw) == 0 || len(raw) > maxCertBytes {
		return nil, fmt.Errorf("invalid Zot trust file size for %s", name)
	}
	return raw, nil
}

func publish(output *os.Root, pem []byte) error {
	var nonce [16]byte
	rand.Read(nonce[:])
	staged := fmt.Sprintf(".ca-%x.tmp", nonce)
	file, err := output.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("stage Zot trust: %w", err)
	}
	defer output.Remove(staged)
	_, writeErr := file.Write(pem)
	modeErr := file.Chmod(outputMode)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, modeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write staged Zot trust: %w", err)
	}
	if err := output.Rename(staged, issuerFile); err != nil {
		return fmt.Errorf("publish Zot trust: %w", err)
	}
	directory, err := output.Open(".")
	if err != nil {
		return fmt.Errorf("open published Zot trust directory: %w", err)
	}
	defer directory.Close()
	return directory.Sync()
}
