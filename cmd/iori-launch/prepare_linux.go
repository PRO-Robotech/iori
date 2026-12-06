// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/gowebpki/jcs"
	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	maxDeliveryConfigBytes = 256 << 10
	maxDeliveryTrustBytes  = 1 << 20
	maxAssertionBytes      = 16 << 10
	maxPodUIDBytes         = 64
)

var (
	errDeliveryConfig = errors.New("invalid protected value delivery configuration")
	errDeliveryInput  = errors.New("protected value delivery file is unavailable or invalid")
	errDeliveryTrust  = errors.New("invalid protected value delivery trust material")
	errDeliveryDigest = errors.New("protected value delivery material differs from the approved plan")
	errDelivery       = errors.New("protected workload value delivery failed")
)

type deliveryFileConfig struct {
	Delivery            workloaddelivery.Config `json:"delivery"`
	KanameCAFile        string                  `json:"kanameCAFile"`
	VaultCAFile         string                  `json:"vaultCAFile"`
	KanamePublicKeyFile string                  `json:"kanamePublicKeyFile"`
	PodUIDFile          string                  `json:"podUIDFile"`
	AssertionFile       string                  `json:"assertionFile"`
}

func prepareValueFiles(args []string) error {
	if len(args) != 2 || args[0] != workloaddelivery.ConfigFile || !workloaddelivery.ValidMaterialDigest(args[1]) {
		return errDeliveryConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()

	raw, err := readDeliveryInput(args[0], maxDeliveryConfigBytes)
	if err != nil {
		return errDeliveryConfig
	}
	defer clear(raw)
	config, err := decodeDeliveryConfig(raw)
	if err != nil {
		return err
	}
	if !config.approvedPaths() {
		return errDeliveryConfig
	}
	trust, err := readDeliveryTrust(config, raw, args[1])
	if err != nil {
		return err
	}
	volume, err := openValueVolume()
	if err != nil {
		return err
	}
	defer volume.Close()
	podUID, err := readDeliveryInput(config.PodUIDFile, maxPodUIDBytes)
	if err != nil {
		return err
	}
	assertion, err := readDeliveryInput(config.AssertionFile, maxAssertionBytes)
	if err != nil {
		return err
	}
	defer clear(assertion)
	values, err := workloaddelivery.Deliver(ctx, config.Delivery, trust, string(podUID), assertion)
	switch err {
	case workloaddelivery.ErrConfig, workloaddelivery.ErrIssuer, workloaddelivery.ErrVault:
		return err
	}
	if err != nil || ctx.Err() != nil {
		return errDelivery
	}
	return publishPreparedValues(volume, values)
}

func (config deliveryFileConfig) approvedPaths() bool {
	return config.KanameCAFile == workloaddelivery.InputMount+"/"+workloaddelivery.KanameCAFileName &&
		config.VaultCAFile == workloaddelivery.InputMount+"/"+workloaddelivery.VaultCAFileName &&
		config.KanamePublicKeyFile == workloaddelivery.InputMount+"/"+workloaddelivery.SigningKeyFileName &&
		config.PodUIDFile == workloaddelivery.InputMount+"/"+workloaddelivery.PodUIDFileName &&
		config.AssertionFile == workloaddelivery.InputMount+"/"+workloaddelivery.TokenFileName
}

func decodeDeliveryConfig(raw []byte) (deliveryFileConfig, error) {
	var config deliveryFileConfig
	// Validate duplicate names and Unicode without using the JCS output to
	// decode Vault versions, since JCS represents numbers as float64.
	canonical, err := jcs.Transform(raw)
	clear(canonical)
	if err != nil || json.Unmarshal(raw, &config) != nil || config.Delivery.Bindings == nil {
		return deliveryFileConfig{}, errDeliveryConfig
	}
	// An exact typed round trip rejects unknown, missing, null and case-folded
	// properties at all levels. Decode numbers without losing int64 precision.
	encoded, err := json.Marshal(config)
	if err != nil || !reflect.DeepEqual(deliveryConfigObject(raw), deliveryConfigObject(encoded)) {
		return deliveryFileConfig{}, errDeliveryConfig
	}
	paths := []string{config.KanameCAFile, config.VaultCAFile, config.KanamePublicKeyFile, config.PodUIDFile, config.AssertionFile}
	for _, path := range paths {
		if !validDeliveryPath(path) {
			return deliveryFileConfig{}, errDeliveryConfig
		}
	}
	return config, nil
}

func deliveryConfigObject(raw []byte) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	_ = decoder.Decode(&object) // The caller has validated the JSON syntax.
	return object
}

func validDeliveryPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && len(path) <= 4096 &&
		!strings.ContainsAny(path, "\x00\r\n")
}

func readDeliveryInput(path string, limit int) ([]byte, error) {
	fd, err := openDeliveryInput(path, limit)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if !isReadOnlyMount(fd) {
		return nil, errDeliveryInput
	}
	raw, err := readPinnedFile(fd, limit)
	if err != nil || len(raw) == 0 {
		clear(raw)
		return nil, errDeliveryInput
	}
	return raw, nil
}

func openDeliveryInput(path string, limit int) (int, error) {
	if !validDeliveryPath(path) {
		return -1, errDeliveryInput
	}
	mount := filepath.Dir(path)
	directory, err := trustedfile.OpenDirectory(filepath.Dir(mount))
	if err != nil {
		return -1, errDeliveryInput
	}
	defer directory.Close()
	ancestor := int(directory.Fd())
	name := filepath.Base(mount)
	if mount == "/" {
		name = "."
	}
	parent, err := unix.Openat(ancestor, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, errDeliveryInput
	}
	defer unix.Close(parent)
	var stat unix.Stat_t
	if unix.Fstat(parent, &stat) != nil || (stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) {
		return -1, errDeliveryInput
	}
	// Kubernetes can expose mode 0777 on an AtomicWriter volume's mount
	// directory. Allow writable mode bits only at a read-only mount boundary.
	if stat.Mode&0022 != 0 && (!isReadOnlyMount(parent) || !isSeparateMount(ancestor, parent)) {
		return -1, errDeliveryInput
	}
	// Kubernetes AtomicWriter uses <name> -> ..data/<name> and rotates
	// ..data within the same mount. Pin the resolved inode before reading.
	fd, err := unix.Openat2(parent, filepath.Base(path), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return -1, errDeliveryInput
	}
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size > int64(limit) ||
		(stat.Uid != 0 && int(stat.Uid) != os.Geteuid()) || stat.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, errDeliveryInput
	}
	return fd, nil
}

func isReadOnlyMount(fd int) bool {
	var filesystem unix.Statfs_t
	return unix.Fstatfs(fd, &filesystem) == nil && filesystem.Flags&unix.ST_RDONLY != 0
}

// The caller first verifies the O_PATH descriptor is a regular file. Reopen
// that inode without resolving the original path again.
func readPinnedFile(fd, limit int) ([]byte, error) {
	opened, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(opened), "protected value delivery file")
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		return nil, errDeliveryInput
	}
	return raw, nil
}

func readDeliveryTrust(config deliveryFileConfig, configBytes []byte, digest string) (workloaddelivery.Trust, error) {
	kanameCA, err := readDeliveryInput(config.KanameCAFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	vaultCA, err := readDeliveryInput(config.VaultCAFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	signingKey, err := readDeliveryInput(config.KanamePublicKeyFile, maxDeliveryTrustBytes)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	return decodeApprovedDeliveryTrust(configBytes, kanameCA, vaultCA, signingKey, digest)
}

func decodeApprovedDeliveryTrust(config, kanameCA, vaultCA, signingKey []byte, digest string) (workloaddelivery.Trust, error) {
	if workloaddelivery.MaterialDigest(config, kanameCA, vaultCA, signingKey) != digest {
		return workloaddelivery.Trust{}, errDeliveryDigest
	}
	kaname, err := decodeDeliveryRoots(kanameCA)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	vault, err := decodeDeliveryRoots(vaultCA)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	key, err := parseDeliveryKey(signingKey)
	if err != nil {
		return workloaddelivery.Trust{}, err
	}
	return workloaddelivery.Trust{KanameRootCAs: kaname, VaultRootCAs: vault, SigningKey: key}, nil
}

func decodeDeliveryRoots(raw []byte) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errDeliveryTrust
	}
	return roots, nil
}

func parseDeliveryKey(raw []byte) (*rsa.PublicKey, error) {
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || !bytes.HasPrefix(raw, []byte("-----BEGIN PUBLIC KEY-----")) ||
		bytes.Count(raw, []byte("-----BEGIN")) != 1 || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errDeliveryTrust
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := public.(*rsa.PublicKey)
	if err != nil || !ok || key.N.BitLen() < 2048 || key.E < 3 || key.E%2 == 0 {
		return nil, errDeliveryTrust
	}
	return key, nil
}
