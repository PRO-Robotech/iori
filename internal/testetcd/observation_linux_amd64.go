// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

// Package testetcd запускает учебный quorum etcd для нативных тестов Iori.
package testetcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	distributionEnv   = "IORI_TEST_NATIVE_ETCD_DIR"
	observationWriter = "iori-observation-writer"
)

type Cluster struct {
	etcd, etcdctl            string
	work, caPath, peerCAPath string
	root                     fixtureTLS
	writer                   fixtureTLS
	ca                       fixtureCA
	members                  [3]fixtureMember
	clusterID                uint64
	initial                  string
	installation             string
}

type fixtureTLS struct {
	cert, key string
	tls       tls.Certificate
}

type fixtureMember struct {
	clientURL, peerURL string
	server, peer       fixtureTLS
	id                 uint64
	process            *exec.Cmd
	done               chan error
}

// StartObservation запускает изолированный quorum с правами на журнал наблюдения.
func StartObservation(t *testing.T, installation string) *Cluster {
	t.Helper()
	dir := os.Getenv(distributionEnv)
	if dir == "" {
		t.Skip("set " + distributionEnv + " to the pinned Linux/amd64 etcd 3.7.4 distribution")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal(distributionEnv + " requires an absolute distribution path")
	}
	fixture := &Cluster{
		work: t.TempDir(), ca: newFixtureCA(t), installation: installation,
		etcd: filepath.Join(dir, "etcd"), etcdctl: filepath.Join(dir, "etcdctl"),
	}
	pinNativeBinary(t, fixture.etcd, "6fcf4a133e477a2340c59a287461b4988f0ed5c7559ff4750a8695ac41ae5a2a")
	pinNativeBinary(t, fixture.etcdctl, "ff8e0deff16e6c4cb982f5b7dd473fed0d3972355363317b106ec9cd5f8666b0")
	fixture.caPath = filepath.Join(fixture.work, "client-ca.pem")
	writeNativePEM(t, fixture.caPath, "CERTIFICATE", fixture.ca.cert.Raw)
	peerCA := newFixtureCA(t)
	fixture.peerCAPath = filepath.Join(fixture.work, "peer-ca.pem")
	writeNativePEM(t, fixture.peerCAPath, "CERTIFICATE", peerCA.cert.Raw)
	fixture.root = fixture.issue(t, fixture.ca, "root", x509.ExtKeyUsageClientAuth)
	fixture.writer = fixture.issue(t, fixture.ca, observationWriter, x509.ExtKeyUsageClientAuth)
	addresses := reserveNativeAddresses(t, 6)
	initial := make([]string, len(fixture.members))
	for i := range fixture.members {
		member := &fixture.members[i]
		member.clientURL, member.peerURL = "https://"+addresses[i], "https://"+addresses[i+3]
		member.server = fixture.issue(t, fixture.ca, fmt.Sprintf("server-%d", i), x509.ExtKeyUsageServerAuth)
		member.peer = fixture.issue(t, peerCA, fmt.Sprintf("peer-%d", i), x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
		initial[i] = fmt.Sprintf("observation-%d=%s", i, member.peerURL)
	}
	fixture.initial = strings.Join(initial, ",")
	t.Cleanup(func() {
		for i := range fixture.members {
			fixture.StopMember(t, i)
		}
		if t.Failed() {
			for i := range fixture.members {
				// Never print credentials or configuration. Only bounded daemon diagnostics.
				raw, _ := os.ReadFile(filepath.Join(fixture.work, fmt.Sprintf("member-%d.log", i)))
				t.Logf("native etcd member %d log tail:\n%s", i, raw[max(0, len(raw)-1600):])
			}
		}
	})
	for i := range fixture.members {
		fixture.StartMember(t, i)
	}
	fixture.WaitHealthy(t)
	fixture.VerifyMembers(t)

	fixture.mustControl(t, "user", "add", "root", "--no-password")
	fixture.mustControl(t, "user", "grant-role", "root", "root")
	fixture.mustControl(t, "user", "add", observationWriter, "--no-password")
	fixture.mustControl(t, "role", "add", "observations")
	fixture.mustControl(t, "role", "grant-permission", "observations", "read", fixture.AdmissionKey())
	fixture.mustControl(t, "role", "grant-permission", "observations", "readwrite", fixture.ObservationPrefix()+"/", "--prefix")
	fixture.mustControl(t, "user", "grant-role", observationWriter, "observations")
	fixture.mustControl(t, "auth", "enable")
	return fixture
}

func pinNativeBinary(t *testing.T, path, expected string) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		t.Fatalf("unexpected digest for pinned %s: %v", filepath.Base(path), err)
	}
	t.Logf("pinned %s SHA-256 %s", filepath.Base(path), expected)
}

func reserveNativeAddresses(t *testing.T, count int) []string {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	addresses := make([]string, 0, count)
	for range count {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		addresses = append(addresses, listener.Addr().String())
	}
	return addresses
}

func (f *Cluster) issue(t *testing.T, ca fixtureCA, name string, usages ...x509.ExtKeyUsage) fixtureTLS {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
	}
	template.Subject.CommonName = name
	if slices.Contains(usages, x509.ExtKeyUsageServerAuth) {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate := fixtureTLS{
		cert: filepath.Join(f.work, name+".crt"), key: filepath.Join(f.work, name+".key"),
		tls: tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: private},
	}
	writeNativePEM(t, certificate.cert, "CERTIFICATE", der)
	writeNativePEM(t, certificate.key, "PRIVATE KEY", key)
	return certificate
}

func writeNativePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *Cluster) StartMember(t *testing.T, i int) {
	t.Helper()
	m := &f.members[i]
	name := fmt.Sprintf("observation-%d", i)
	log, err := os.OpenFile(filepath.Join(f.work, fmt.Sprintf("member-%d.log", i)), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(f.etcd, "--name", name, "--data-dir", filepath.Join(f.work, name),
		"--listen-client-urls", m.clientURL, "--advertise-client-urls", m.clientURL,
		"--listen-peer-urls", m.peerURL, "--initial-advertise-peer-urls", m.peerURL,
		"--initial-cluster-token", filepath.Base(f.work), "--initial-cluster", f.initial,
		"--cert-file", m.server.cert, "--key-file", m.server.key, "--trusted-ca-file", f.caPath, "--client-cert-auth=true",
		"--peer-cert-file", m.peer.cert, "--peer-key-file", m.peer.key, "--peer-trusted-ca-file", f.peerCAPath, "--peer-client-cert-auth=true",
		"--enable-grpc-gateway=false")
	cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	m.process = cmd
	m.done = make(chan error, 1)
	done := m.done
	go func() { done <- cmd.Wait() }()
}

func (f *Cluster) StopMember(t *testing.T, i int) {
	t.Helper()
	m := &f.members[i]
	if m.process == nil {
		return
	}
	if err := m.process.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("stop owned etcd member %d: %v", i, err)
	}
	select {
	case <-m.done:
	case <-time.After(3 * time.Second):
		t.Errorf("owned etcd member %d did not exit", i)
	}
	m.process = nil
}

func (f *Cluster) control(ctx context.Context, args ...string) ([]byte, error) {
	return f.controlInput(ctx, nil, args...)
}

func (f *Cluster) controlInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	urls := []string{f.members[0].clientURL, f.members[1].clientURL, f.members[2].clientURL}
	base := []string{"--endpoints", strings.Join(urls, ","), "--cacert", f.caPath,
		"--cert", f.root.cert, "--key", f.root.key, "--dial-timeout=850ms", "--command-timeout=2s"}
	cmd := exec.CommandContext(ctx, f.etcdctl, append(base, args...)...)
	cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	var failure *exec.ExitError
	if errors.As(err, &failure) {
		return failure.Stderr, err
	}
	return out, err
}

func (f *Cluster) mustControl(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	out, err := f.control(ctx, args...)
	if err != nil {
		t.Fatalf("etcdctl %s failed: %v\n%s", args, err, out)
	}
	return out
}

func (f *Cluster) WaitHealthy(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for {
		out, err := f.control(ctx, "endpoint", "health")
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("native etcd quorum did not become healthy: %v\n%s", err, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (f *Cluster) VerifyMembers(t *testing.T) {
	t.Helper()
	var members []struct {
		Endpoint string
		Status   struct {
			Header struct {
				Cluster uint64 `json:"cluster_id"`
				Member  uint64 `json:"member_id"`
			}
			Leader uint64
		}
	}
	if err := json.Unmarshal(f.mustControl(t, "--write-out=json", "endpoint", "status"), &members); err != nil ||
		len(members) != len(f.members) {
		t.Fatalf("invalid native member list: %v", err)
	}
	if f.clusterID == 0 {
		f.clusterID = members[0].Status.Header.Cluster
	}
	seen := make(map[uint64]bool, len(members))
	leader := members[0].Status.Leader
	for _, report := range members {
		cluster, id := report.Status.Header.Cluster, report.Status.Header.Member
		index := slices.IndexFunc(f.members[:], func(member fixtureMember) bool { return member.clientURL == report.Endpoint })
		if cluster == 0 || cluster != f.clusterID || id == 0 || seen[id] || index < 0 ||
			report.Status.Leader != leader || (f.members[index].id != 0 && f.members[index].id != id) {
			t.Fatal("native member identity, leader or cluster pin changed")
		}
		seen[id], f.members[index].id = true, id
	}
	if !seen[leader] {
		t.Fatal("etcd reported a leader outside the isolated cluster")
	}
	t.Logf("verified native mTLS quorum %x with %d distinct members", f.clusterID, len(members))
}

// ClientConfig хранит точные параметры подключения к временному quorum.
type ClientConfig struct {
	InstallationID, Key, ClusterID string
	RootCAs                        *x509.CertPool
	ClientCertificate              tls.Certificate
	Timeout                        time.Duration
	Endpoints                      []Endpoint
}

type Endpoint struct {
	Address, MemberID string
	CertificateSHA256 [sha256.Size]byte
}

func (f *Cluster) AdmissionKey() string { return "/iori/" + f.installation + "/wal-admission" }

func (f *Cluster) ObservationPrefix() string { return "/iori/" + f.installation + "/observation" }

func (f *Cluster) MemberID(index int) uint64 { return f.members[index].id }

func (f *Cluster) Writer(order ...int) ClientConfig { return f.config(f.writer.tls, order) }

func (f *Cluster) Administrator(order ...int) ClientConfig { return f.config(f.root.tls, order) }

func (f *Cluster) config(certificate tls.Certificate, order []int) ClientConfig {
	config := ClientConfig{
		InstallationID: f.installation, Key: f.AdmissionKey(), ClusterID: strconv.FormatUint(f.clusterID, 16),
		RootCAs: f.ca.roots, ClientCertificate: certificate, Timeout: 1500 * time.Millisecond,
	}
	for _, index := range order {
		m := f.members[index]
		config.Endpoints = append(config.Endpoints, Endpoint{
			Address: strings.TrimPrefix(m.clientURL, "https://"), MemberID: strconv.FormatUint(m.id, 16),
			CertificateSHA256: sha256.Sum256(m.server.tls.Certificate[0]),
		})
	}
	return config
}

// PutAdmission сохраняет тестовую запись допуска под учётной записью администратора.
func (f *Cluster) PutAdmission(t *testing.T, record []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	out, err := f.controlInput(ctx, record, "put", f.AdmissionKey())
	if err != nil {
		t.Fatalf("native etcd did not store the WAL admission fixture: %v\n%s", err, out)
	}
}

type fixtureCA struct {
	cert  *x509.Certificate
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func newFixtureCA(t *testing.T) fixtureCA {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return fixtureCA{cert: cert, key: private, roots: pool}
}
