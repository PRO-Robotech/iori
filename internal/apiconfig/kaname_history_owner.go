// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type kanameHistoryOwnerConfiguration struct {
	Version        int                `json:"version"`
	InstallationID string             `json:"installationId"`
	CallerURI      string             `json:"callerUri"`
	Timeout        Duration           `json:"timeout"`
	Listen         ControllerListener `json:"listen"`
	SigningKeyFile string             `json:"signingKeyFile"`
	Quorum         walOwnerQuorum     `json:"quorum"`
}

// OpenKanameHistoryOwner assembles a separate installation owner's listener.
// Its only upstream connection is the reader for the installed etcd key.
func OpenKanameHistoryOwner(path string) (*http.Server, func() error, error) {
	const name = "Kaname registration history owner"
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted Kaname registration history owner configuration")
	}
	defer clear(raw)
	var cfg kanameHistoryOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, name+" configuration"); err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 3*time.Second {
		return nil, nil, errors.New("Kaname registration history owner requires version 1 and a timeout up to 3s")
	}
	server, err := ownerListener(cfg.Listen, name, timeout)
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	quorum, err := cfg.Quorum.etcdConfig(cfg.InstallationID)
	if err != nil {
		return nil, nil, fmt.Errorf("configure Kaname history quorum: %w", err)
	}
	key, err := loadKanameHistorySigningKey(cfg.SigningKeyFile)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	if key.Equal(server.TLSConfig.Certificates[0].PrivateKey) || key.Equal(quorum.ClientCertificate.PrivateKey) {
		return nil, nil, errors.New("Kaname history signing key must be dedicated to signing")
	}
	reader, err := walauthority.NewEtcdKanameHistoryReader(quorum)
	if err != nil {
		return nil, nil, fmt.Errorf("configure Kaname history quorum: %w", err)
	}
	server.Handler, err = walauthority.NewKanameHistoryOwner(walauthority.KanameHistoryOwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.CallerURI, Timeout: timeout, SigningKey: key,
	}, reader)
	if err != nil {
		_ = reader.Close()
		return nil, nil, err
	}
	return server, reader.Close, nil
}

func loadKanameHistorySigningKey(path string) (ed25519.PrivateKey, error) {
	invalid := errors.New("Kaname history signing key requires one protected Ed25519 PKCS#8 PEM private key")
	raw, err := readMaterial(path, maxPrivateKeySize, true)
	defer clear(raw)
	if err != nil || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, invalid
	}
	block, rest := pem.Decode(bytes.TrimSpace(raw))
	if block == nil {
		return nil, invalid
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, invalid
	}
	return private, nil
}
