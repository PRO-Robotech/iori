// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/criguard"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadexec"
)

const (
	maxConfigSize      = 64 << 10
	maxCertificateSize = 256 << 10
	maxPrivateKeySize  = 64 << 10
	maxTokenSize       = 16 << 10
)

type config struct {
	Version          int                    `json:"version"`
	InstallationID   string                 `json:"installationId"`
	ClusterID        string                 `json:"clusterId"`
	NodeUID          string                 `json:"nodeUid"`
	Runtime          runtimeConfig          `json:"runtime"`
	Frontend         frontendConfig         `json:"frontend"`
	JournalDirectory string                 `json:"journalDirectory"`
	ScopeFile        string                 `json:"scopeFile"`
	Timeout          string                 `json:"timeout"`
	MutationTimeout  string                 `json:"mutationTimeout,omitempty"`
	BirthListener    birthListenerConfig    `json:"birthListener"`
	Kubernetes       kubernetesPolicyConfig `json:"kubernetes"`
	ExecObservation  *execObservationConfig `json:"execObservation,omitempty"`
	JobPodCgroup     *jobPodCgroupConfig    `json:"jobPodCgroup,omitempty"`

	timeout, mutationTimeout time.Duration
}

type execObservationConfig struct {
	Socket            string                     `json:"socket"`
	BundleRoot        string                     `json:"bundleRoot"`
	RuntimeClass      string                     `json:"runtimeClass"`
	TerminalReaderURI string                     `json:"terminalReaderUri,omitempty"`
	LauncherSHA256    string                     `json:"launcherSha256"`
	Applications      map[string]execApplication `json:"applications"`
}

type jobPodCgroupConfig struct {
	Driver         string `json:"driver"`
	RuntimeClass   string `json:"runtimeClass"`
	RuntimeHandler string `json:"runtimeHandler"`
}

type execApplication struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

var runtimeClassName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
var runtimeHandlerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var executableSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (e execObservationConfig) observerConfig() workloadexec.Config {
	apps := make(map[string]workloadexec.Application, len(e.Applications))
	for image, file := range e.Applications {
		apps[image] = workloadexec.Application{Path: file.Path, SHA256: file.SHA256}
	}
	return workloadexec.Config{Socket: e.Socket, BundleRoot: e.BundleRoot, LauncherSHA256: e.LauncherSHA256, Applications: apps}
}

type runtimeConfig struct {
	Socket   string  `json:"socket"`
	NodeName string  `json:"nodeName"`
	PeerUID  *uint32 `json:"peerUid"`
}

type frontendConfig struct {
	Socket    string  `json:"socket"`
	ClientUID *uint32 `json:"clientUid"`
}

type birthListenerConfig struct {
	Listen    listenerConfig `json:"listen"`
	PeerURI   string         `json:"peerUri"`
	CallerURI string         `json:"callerUri"`
}

type listenerConfig struct {
	Address         string `json:"address"`
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	ClientCAFile    string `json:"clientCAFile"`
}

type kubernetesPolicyConfig struct {
	Origin     string                              `json:"origin"`
	CAFile     string                              `json:"caFile"`
	TokenFile  string                              `json:"tokenFile"`
	Namespaces map[string]criguard.NamespacePolicy `json:"namespaces"`
}

func loadConfig(path string) (config, error) {
	var cfg config
	if !validPath(path) {
		return cfg, errors.New("configuration requires a clean absolute path")
	}
	raw, err := trustedfile.Read(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read protected runtime guard configuration")
	}
	defer clear(raw)
	// Validate JSON types before canonicalizing numbers. The closed typed
	// round trip then checks property names and completeness at every level.
	if !utf8.Valid(raw) || json.Unmarshal(raw, &cfg) != nil {
		return config{}, errors.New("invalid runtime guard configuration JSON")
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || !jwsv1.DecodeCanonical(canonical, &cfg) {
		return config{}, errors.New("invalid runtime guard configuration schema")
	}
	if err := cfg.validate(path); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func (c *config) validate(path string) error {
	if c.Version != 1 || !jwsv1.ValidID(c.InstallationID) || !jwsv1.ValidID(c.ClusterID) || !jwsv1.ValidID(c.NodeUID) {
		return errors.New("runtime guard requires version 1 and the exact installation, cluster and node identities")
	}
	if c.Runtime.NodeName == "" || c.Runtime.PeerUID == nil || c.Frontend.ClientUID == nil {
		return errors.New("runtime guard requires a node name and explicit Unix peer UIDs")
	}
	if filepath.Dir(c.Runtime.Socket) == filepath.Dir(c.Frontend.Socket) {
		return errors.New("runtime and kubelet Unix sockets require separate directories")
	}
	listen := c.BirthListener.Listen
	paths := []string{c.Runtime.Socket, c.Frontend.Socket, c.JournalDirectory, listen.CertificateFile, listen.KeyFile, listen.ClientCAFile,
		c.Kubernetes.CAFile, c.Kubernetes.TokenFile, c.ScopeFile}
	for _, material := range paths {
		if !validPath(material) {
			return errors.New("runtime guard paths must be clean and absolute")
		}
	}
	if c.ScopeFile == path || slices.Contains(paths[:len(paths)-1], c.ScopeFile) || strings.HasPrefix(c.ScopeFile, c.JournalDirectory+"/") {
		return errors.New("runtime journal scope requires a dedicated file outside the journal directory")
	}
	if exec := c.ExecObservation; exec != nil {
		if !validPath(exec.Socket) || !validPath(exec.BundleRoot) || exec.Socket == path || slices.Contains(paths, exec.Socket) ||
			filepath.Dir(exec.Socket) == filepath.Dir(c.Runtime.Socket) || strings.HasPrefix(exec.Socket, c.JournalDirectory+"/") ||
			len(exec.RuntimeClass) > 253 || !runtimeClassName.MatchString(exec.RuntimeClass) ||
			!executableSHA.MatchString(exec.LauncherSHA256) || len(exec.Applications) == 0 {
			return errors.New("runtime exec observation requires a dedicated socket, bundle root, class and pinned ELF identities")
		}
		if exec.TerminalReaderURI != "" && (!ownerhttp.ValidPeerURI(exec.TerminalReaderURI) ||
			exec.TerminalReaderURI == c.BirthListener.CallerURI || exec.TerminalReaderURI == c.BirthListener.PeerURI) {
			return errors.New("terminal Job exec observation requires a separate reader URI")
		}
		for image, file := range exec.Applications {
			if _, err := spec.ParseImage(image); err != nil || !validPath(file.Path) || !executableSHA.MatchString(file.SHA256) {
				return errors.New("runtime exec observation requires pinned images, absolute application paths and SHA-256 digests")
			}
		}
	}
	if c.JobPodCgroup != nil {
		if err := c.JobPodCgroup.validate(c.ExecObservation); err != nil {
			return err
		}
	}
	var err error
	c.timeout, err = time.ParseDuration(c.Timeout)
	if err != nil || c.timeout <= 0 || c.timeout > 30*time.Second {
		return errors.New("runtime guard timeout must be between 0 and 30s")
	}
	c.mutationTimeout = 2 * time.Minute
	if c.MutationTimeout != "" {
		c.mutationTimeout, err = time.ParseDuration(c.MutationTimeout)
		if err != nil || c.mutationTimeout < c.timeout || c.mutationTimeout > 10*time.Minute {
			return errors.New("runtime guard mutationTimeout must be at least timeout and at most 10m")
		}
	}
	return nil
}

func (c jobPodCgroupConfig) validate(exec *execObservationConfig) error {
	if c.Driver != "systemd" && c.Driver != "cgroupfs" {
		return errors.New("Job Pod cgroup observation requires driver systemd or cgroupfs")
	}
	if exec == nil || exec.TerminalReaderURI == "" || c.RuntimeClass != exec.RuntimeClass || !runtimeHandlerName.MatchString(c.RuntimeHandler) {
		return errors.New("Job Pod cgroup observation requires an explicit handler for the installed terminal Job RuntimeClass")
	}
	return nil
}

func validPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && len(path) <= 4096 && !strings.ContainsAny(path, "\x00\r\n")
}

func (l birthListenerConfig) server(timeout time.Duration, terminalReaderURI string) (*http.Server, error) {
	host, port, splitErr := net.SplitHostPort(l.Listen.Address)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if splitErr != nil || portErr != nil || number == 0 || strings.ContainsAny(host, " \t\r\n/?#@") {
		return nil, errors.New("runtime journal readback requires an explicit TCP address and port")
	}
	if !ownerhttp.ValidPeerURI(l.PeerURI) || !ownerhttp.ValidPeerURI(l.CallerURI) || l.PeerURI == l.CallerURI {
		return nil, errors.New("runtime journal readback requires distinct exact SPIFFE URIs")
	}
	cert, err := trustedfile.Read(l.Listen.CertificateFile, maxCertificateSize, false)
	if err != nil {
		return nil, errors.New("could not read protected runtime guard certificate")
	}
	key, err := trustedfile.Read(l.Listen.KeyFile, maxPrivateKeySize, true)
	if err != nil {
		return nil, errors.New("could not read protected runtime guard private key")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || !ownerhttp.MatchesPeerURI(pair.Leaf, l.PeerURI) ||
		!ownerhttp.CertificateChainValidAt([]*x509.Certificate{pair.Leaf}, time.Now()) {
		return nil, errors.New("runtime journal readback certificate does not match its installed SPIFFE identity")
	}
	roots, err := readRoots(l.Listen.ClientCAFile)
	if err != nil {
		return nil, errors.New("could not load runtime journal reader trust roots")
	}
	credentials := &tls.Config{
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return errors.New("runtime journal reader SPIFFE identity required")
			}
			peer := state.PeerCertificates[0]
			if ownerhttp.MatchesPeerURI(peer, l.CallerURI) ||
				(terminalReaderURI != "" && ownerhttp.MatchesPeerURI(peer, terminalReaderURI)) {
				return nil
			}
			return errors.New("runtime journal reader SPIFFE identity required")
		},
	}
	readTimeout := min(timeout, 5*time.Second)
	return &http.Server{Addr: l.Listen.Address, TLSConfig: credentials, ReadHeaderTimeout: min(readTimeout, 2*time.Second),
		ReadTimeout: readTimeout, WriteTimeout: readTimeout + timeout, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}, nil
}

func (k kubernetesPolicyConfig) policy(ctx context.Context, nodeName, nodeUID, terminalJobRuntimeClass string, timeout time.Duration) (*criguard.KubernetesPolicy, error) {
	roots, err := readRoots(k.CAFile)
	if err != nil {
		return nil, errors.New("could not load runtime guard Kubernetes trust roots")
	}
	if _, err := k.credential(ctx); err != nil {
		return nil, err
	}
	return criguard.NewKubernetesPolicy(criguard.KubernetesPolicyConfig{Origin: k.Origin, RootCAs: roots, Credentials: k.credential,
		Timeout: timeout, NodeName: nodeName, NodeUID: kubeobserve.UID(nodeUID), Namespaces: k.Namespaces, TerminalJobRuntimeClass: terminalJobRuntimeClass})
}

func (k kubernetesPolicyConfig) credential(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := trustedfile.Read(k.TokenFile, maxTokenSize, true)
	if err != nil {
		return "", errors.New("could not read protected runtime guard Kubernetes token")
	}
	defer clear(raw)
	token := bytes.TrimSpace(raw)
	if len(token) == 0 {
		return "", errors.New("runtime guard Kubernetes token is empty")
	}
	return string(token), nil
}

func readRoots(path string) (*x509.CertPool, error) {
	raw, err := trustedfile.Read(path, maxCertificateSize, false)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errors.New("the CA bundle requires PEM certificates")
	}
	return roots, nil
}
