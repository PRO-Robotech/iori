// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindadmissioncert

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	issuedDirectory = "/tls"
	trustDirectory  = "/trust"
	outputDirectory = "/run/iori-native-admission"
	certFile        = "tls.crt"
	keyFile         = "tls.key"
	trustFile       = "ca.crt"
	certMode        = 0o444
	keyMode         = 0o400
	maxCertBytes    = 64 << 10
	maxKeyBytes     = 32 << 10
)

var generationName = regexp.MustCompile(`^version-[0-9a-f]{32}$`)

// Run publishes the Kind kube-apiserver's local admission client certificate
// or checks the certificate and private key currently published on disk.
func Run(ctx context.Context, args []string) error {
	if len(args) != 1 || (args[0] != "sync" && args[0] != "ready") {
		return errors.New("expected kind-admission-cert sync or ready")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	output, err := openOutput(outputDirectory)
	if err != nil {
		return err
	}
	defer output.Close()
	trust, err := os.OpenRoot(trustDirectory)
	if err != nil {
		return errors.New("could not open the admission client trust projection")
	}
	defer trust.Close()
	if args[0] == "ready" {
		return checkReady(output, trust, time.Now())
	}
	issued, err := os.OpenRoot(issuedDirectory)
	if err != nil {
		return errors.New("could not open the admission client certificate projection")
	}
	defer issued.Close()
	guard, err := lockOutput(output)
	if err != nil {
		return err
	}
	defer guard.Close()
	syncLoop(ctx, issued, trust, output, 2*time.Second)
	return nil
}

func openOutput(path string) (*os.Root, error) {
	failure := errors.New("admission output directory must be owned by the publisher and writable only by its owner")
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !owned(info) || info.Mode().Perm()&0o022 != 0 {
		return nil, failure
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, failure
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || !owned(actual) || actual.Mode().Perm()&0o022 != 0 {
		root.Close()
		return nil, failure
	}
	return root, nil
}

func lockOutput(root *os.Root) (*os.File, error) {
	failure := errors.New("could not obtain the admission certificate publisher lock")
	guard, err := root.OpenFile(".sync.lock", os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, failure
	}
	info, err := guard.Stat()
	if err != nil || !ownedFile(info, 0o600) || unix.Flock(int(guard.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		guard.Close()
		return nil, failure
	}
	return guard, nil
}

func syncLoop(ctx context.Context, issued, trust, output *os.Root, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		// The two input mounts can rotate independently. An incomplete or invalid
		// rotation leaves the last valid generation available for kube-apiserver.
		_ = syncOnce(issued, trust, output, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func syncOnce(issued, trust, output *os.Root, now time.Time) error {
	pair, err := readPair(issued, false)
	if err != nil {
		return err
	}
	defer clear(pair.key)
	if err := verifyPair(pair, trust, now); err != nil {
		return err
	}
	previous, err := currentGeneration(output)
	if err != nil {
		return err
	}
	if previous != "" {
		current, err := readGeneration(output, previous)
		defer clear(current.key)
		if err == nil && bytes.Equal(current.cert, pair.cert) && bytes.Equal(current.key, pair.key) {
			return nil
		}
	}
	return publishPair(output, previous, pair)
}

func checkReady(output, trust *os.Root, now time.Time) error {
	name, err := currentGeneration(output)
	if err != nil || name == "" {
		return errors.New("no published admission client certificate generation")
	}
	pair, err := readGeneration(output, name)
	if err != nil {
		return err
	}
	defer clear(pair.key)
	return verifyPair(pair, trust, now)
}

func verifyPair(pair certificatePair, trust *os.Root, now time.Time) error {
	ca, err := readBounded(trust, trustFile, maxCertBytes, 0)
	if err != nil {
		return errors.New("could not read the admission client trust projection")
	}
	return pair.validate(ca, now)
}

func currentGeneration(output *os.Root) (string, error) {
	name, err := output.Readlink("current")
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !generationName.MatchString(name) {
		return "", errors.New("invalid admission client current link")
	}
	return name, nil
}

func readGeneration(output *os.Root, name string) (certificatePair, error) {
	info, err := output.Lstat(name)
	if err != nil || !info.IsDir() || !owned(info) || info.Mode().Perm() != 0o700 {
		return certificatePair{}, errors.New("invalid published admission client directory")
	}
	root, err := output.OpenRoot(name)
	if err != nil {
		return certificatePair{}, errors.New("could not open published admission client directory")
	}
	defer root.Close()
	return readPair(root, true)
}

func readPair(root *os.Root, published bool) (certificatePair, error) {
	var certPerm, keyPerm os.FileMode
	if published {
		certPerm, keyPerm = certMode, keyMode
	}
	cert, err := readBounded(root, certFile, maxCertBytes, certPerm)
	if err != nil {
		return certificatePair{}, errors.New("could not read the admission client certificate")
	}
	key, err := readBounded(root, keyFile, maxKeyBytes, keyPerm)
	if err != nil {
		return certificatePair{}, errors.New("could not read the admission client key")
	}
	return certificatePair{cert: cert, key: key}, nil
}

func readBounded(root *os.Root, name string, max int64, perm os.FileMode) ([]byte, error) {
	failure := errors.New("invalid bounded admission certificate input")
	flags := os.O_RDONLY | unix.O_NONBLOCK
	if perm != 0 {
		flags |= unix.O_NOFOLLOW
	}
	file, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, failure
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max || (perm != 0 && !ownedFile(info, perm)) {
		return nil, failure
	}
	raw, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > max {
		clear(raw)
		return nil, failure
	}
	return raw, nil
}

func publishPair(output *os.Root, previous string, pair certificatePair) error {
	var nonce [16]byte
	rand.Read(nonce[:])
	name := fmt.Sprintf("version-%x", nonce)
	if err := output.Mkdir(name, 0o700); err != nil {
		return errors.New("could not stage the admission client generation")
	}
	published := false
	defer func() {
		if !published {
			removeVersion(output, name)
		}
	}()
	if err := writeVersion(output, name, pair); err != nil {
		return err
	}
	link := ".current-" + name
	if err := output.Symlink(name, link); err != nil {
		return errors.New("could not stage the admission client current link")
	}
	defer output.Remove(link)
	if err := output.Rename(link, "current"); err != nil {
		return errors.New("could not publish the admission client generation")
	}
	published = true
	if err := syncDirectory(output); err != nil {
		return err
	}
	pruneVersions(output, name, previous)
	return nil
}

func writeVersion(output *os.Root, name string, pair certificatePair) error {
	root, err := output.OpenRoot(name)
	if err != nil {
		return errors.New("could not open the staged admission client generation")
	}
	defer root.Close()
	if err := writeFile(root, certFile, pair.cert, certMode); err != nil {
		return err
	}
	if err := writeFile(root, keyFile, pair.key, keyMode); err != nil {
		return err
	}
	return syncDirectory(root)
}

func writeFile(root *os.Root, name string, raw []byte, mode os.FileMode) error {
	failure := errors.New("could not stage an admission client file")
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, mode)
	if err != nil {
		return failure
	}
	_, writeErr := file.Write(raw)
	chmodErr := file.Chmod(mode)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || chmodErr != nil || syncErr != nil || closeErr != nil {
		return failure
	}
	return nil
}

func syncDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return errors.New("could not sync the admission client directory")
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return errors.New("could not sync the admission client directory")
	}
	return nil
}

func pruneVersions(output *os.Root, active, previous string) {
	file, err := output.Open(".")
	if err != nil {
		return
	}
	defer file.Close()
	for removed := 0; removed < 8; {
		entries, err := file.ReadDir(32)
		for _, entry := range entries {
			name := entry.Name()
			info, statErr := entry.Info()
			if statErr == nil && info.IsDir() && owned(info) && info.Mode().Perm() == 0o700 &&
				name != active && name != previous && generationName.MatchString(name) && removableVersion(output, name) {
				removeVersion(output, name)
				removed++
				if removed == 8 {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func removableVersion(root *os.Root, name string) bool {
	dir, err := root.Open(name)
	if err != nil {
		return false
	}
	defer dir.Close()
	entries, err := dir.ReadDir(3)
	if err != nil || len(entries) != 2 {
		return false
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !((entry.Name() == certFile && ownedFile(info, certMode)) ||
			(entry.Name() == keyFile && ownedFile(info, keyMode))) {
			return false
		}
	}
	return true
}

func removeVersion(output *os.Root, name string) {
	_ = output.Remove(name + "/" + keyFile)
	_ = output.Remove(name + "/" + certFile)
	_ = output.Remove(name)
}

func owned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}

func ownedFile(info os.FileInfo, perm os.FileMode) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == perm && owned(info) && info.Sys().(*syscall.Stat_t).Nlink == 1
}
